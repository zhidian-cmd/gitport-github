//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! ① 探路：8KB 并发，首字节赢，其余掐断；建连成功的来源（镜像+直连）全部留用。
//! ② 三步模型：起步按来源数均分大段（测速可靠）→ 修正每 tick 跑（水位填充切尾，
//!    快源多拿慢源少拿）→ 扩容按 UI 线程数 K 补满（每忙通道切一半重派，直到分够）。
//! ③ 派发公式（用户 ect）：所有空闲通道 + 所有未建立通道一起比
//!    ect = piece ÷ 速度 + 爬坡（+ 建连时间，仅未建立），最小者胜；
//!    未建立的赢了就当场建。无速度样本的候选不参选，不用假速度。
//! ④ 事件溯源账本（ledger）：唯一的调度真值。worker 只执行 + 上报事件
//!    （写了 n 字节 / 段完成 / 段弃置 / 通道退出），主循环独占账本；
//!    进度、剩余、速度全部从事件流推导——没有可漂移的影子状态。

pub(crate) mod cache;
pub(crate) mod ledger;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod schedule;

use crate::robot::h1_channel::{self, H1Channel};
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use ledger::{Ledger, Tail};
use schedule::{plan_cuts, plan_dispatch, deal_spans, Assignee};
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{Seek, SeekFrom, Write};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 巡检周期。
const TICK: Duration = Duration::from_millis(500);
/// 速度窗口的 tick 数（4 秒；速率 = 窗口产出 ÷ 4s，窗口逐 tick 淘汰即衰减）。
const WINDOW_TICKS: usize = 8;
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// worker 静默多久重连（有数据流之后；首字节前用更宽的宽限）。
const STALL_RECONNECT: Duration = Duration::from_secs(2);
/// 一条通道连续失败（建连/断流）这么多次就永久退出；有进展即清零。
const MAX_FAILURES: u32 = 5;
/// 失败重试间隔。
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// 僵尸判定：本段 0 字节且已重连 2 次仍无首字节、握段超此时限 → 弃段退出。
const ZOMBIE_SECS: u64 = 4;
/// 来源连续失败这么多次就不再给它加新通道。
const SOURCE_FAIL_CAP: u32 = 3;
/// K 缺省自动时的硬上限（settings.downloadThreads 可压到 ≤32）。
pub(crate) const MAX_K: usize = 32;
/// 自动 K 的最小摊粒：每 64KB 最多一条通道（小文件不多开）。
const INITIAL_PIECE: u64 = 64 * 1024;
/// 长时间零进展判失败（120 轮 × 0.5s = 60s）。
const NO_PROGRESS_ROUNDS: u32 = 120;
/// 冻结回收：忙通道连续这么多 tick 零产出（约 3 秒）→ 整段剩余交回派发。
const STALL_CUT_TICKS: u32 = 6;
/// 事件批量上报门槛（账本游标粒度）。
const REPORT_BYTES: u64 = 256 * 1024;

/// 单个通道的对外状态。
#[derive(Clone, Serialize)]
pub struct ChannelInfo {
    pub label: String,
    pub done: u64,
    pub alive: bool,
}

/// 下载任务对外状态（webui 查进度）。
#[derive(Clone, Serialize)]
pub struct DownloadStatus {
    pub running: bool,
    pub stage: String,
    pub url: String,
    pub path: String,
    pub total: u64,
    pub done: u64,
    pub percent: f64,
    /// 总速度（字节/秒，各通道 4 秒窗口实际产出之和）。
    pub speed: u64,
    pub channels: Vec<ChannelInfo>,
    pub error: String,
}

impl Default for DownloadStatus {
    fn default() -> Self {
        Self {
            running: false,
            stage: "空闲".to_string(),
            url: String::new(),
            path: String::new(),
            total: 0,
            done: 0,
            percent: 0.0,
            speed: 0,
            channels: Vec::new(),
            error: String::new(),
        }
    }
}

static STATUS: OnceLock<Mutex<DownloadStatus>> = OnceLock::new();
fn status_slot() -> &'static Mutex<DownloadStatus> {
    STATUS.get_or_init(|| Mutex::new(DownloadStatus::default()))
}

/// 查当前下载进度。
pub fn status() -> DownloadStatus {
    status_slot().lock().unwrap().clone()
}

fn set_status(f: impl FnOnce(&mut DownloadStatus)) {
    let mut g = status_slot().lock().unwrap();
    f(&mut g);
}

/// URL 拼镜像：无模板走前缀裸拼；有模板共用用法探测的 fill_template（含 {url_enc}）。
fn mirror_url(mirror: &str, template: &str, orig_url: &str) -> String {
    if template.is_empty() {
        format!("{mirror}/{orig_url}")
    } else {
        crate::server::mitm::mirror_discover::fill_template(
            template.to_string(),
            mirror,
            orig_url,
        )
    }
}

/// 301/302/307 相对 Location 解析成绝对 URL。
fn resolve_location(base: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    if let Some(scheme_at) = base.find("://") {
        let scheme = &base[..scheme_at];
        let rest = &base[scheme_at + 3..];
        let host_end = rest.find('/').unwrap_or(rest.len());
        let authority = &rest[..host_end];
        if loc.starts_with('/') {
            return format!("{scheme}://{authority}{loc}");
        }
        let base_path = if host_end < rest.len() {
            &rest[host_end..]
        } else {
            "/"
        };
        let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        return format!("{scheme}://{authority}{dir}/{loc}");
    }
    loc.to_string()
}

/// 直连地址先跟跳一次到最终地址（github.com release 会 302 到 release-assets，
/// 通道若死守 github.com 只会拿到 302）。镜像若也 3xx 则视为该来源不可用，不在这里处理。
async fn resolve_final(url: &str, log: &LogFn) -> String {
    let mut cur = url.to_string();
    for _ in 0..6 {
        let host = host_of(&cur);
        let opened = if let Some(ips) = h1_channel::candidate_ips(&host) {
            match ips.first() {
                Some(ip) => h1_channel::open_at(ip, log).await,
                None => return cur,
            }
        } else {
            h1_channel::open_by_name(&host, log).await
        };
        let Ok(mut ch) = opened else { return cur };
        let Ok(uri) = cur.parse::<http::Uri>() else {
            return cur;
        };
        let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let req = match hyper::Request::builder()
            .method(http::Method::GET)
            .uri(pq)
            .header(http::header::HOST, &host)
            .header(http::header::USER_AGENT, BROWSER_UA)
            .header(http::header::RANGE, "bytes=0-0")
            .body(crate::server::protocol::empty_body())
        {
            Ok(r) => r,
            Err(_) => return cur,
        };
        let Ok(resp) = ch.send(req, HEAD_BUDGET).await else {
            return cur;
        };
        if resp.status().is_redirection() {
            if let Some(loc) = resp.headers().get(http::header::LOCATION) {
                if let Ok(loc) = loc.to_str() {
                    cur = resolve_location(&cur, loc);
                    continue;
                }
            }
        }
        return cur;
    }
    cur
}

/// 从 URL 取 host。
fn host_of(url: &str) -> String {
    url.split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

/// 从原始 URL 末尾取文件名：剥掉 ? 后面（签名/参数），空名兜底 download.bin。
fn file_name_of(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    without_query
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin")
        .to_string()
}

/// 保存路径按文件夹处理：建好文件夹，拼上 URL 里自带的文件名，返回完整路径。
fn target_path(dir: &str, url: &str) -> Result<std::path::PathBuf, String> {
    let folder = std::path::Path::new(dir);
    std::fs::create_dir_all(folder).map_err(|e| format!("创建保存文件夹失败: {e}"))?;
    Ok(folder.join(file_name_of(url)))
}

/// 一个来源（镜像/直连）：可以开多条通道。
struct Source {
    label: String,
    dial_host: String,
    url: String,
    ip: String,
    /// 探测实测：建连毫秒 / 首字节爬坡毫秒（派发公式的建连+爬坡项）。
    dial_ms: u64,
    ramp_ms: u64,
    /// 连续失败次数（超过上限不再给它加通道）。
    fail_count: u32,
}

/// 一条通道在主循环侧的状态（运行真相在账本与事件流里）。
struct Chan {
    src: usize,
    label: String,
    cmd_tx: mpsc::Sender<Cmd>,
    dead: bool,
    /// 生命周期累计写入（事件推导，UI 用）。
    written: u64,
    /// 最近 WINDOW_TICKS 的每 tick 产出（字节）；速率 = Σ ÷ WINDOW_TICKS × 2。
    win: VecDeque<u64>,
    /// 本 tick 产出累计（tick 结束入窗口）。
    tick_out: u64,
    /// 忙碌但连续零产出 tick 数（冻结回收判据）。
    stall: u32,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Chan {
    /// 最近窗口实际产出速率（字节/秒）。
    fn rate(&self) -> f64 {
        if self.win.is_empty() {
            return 0.0;
        }
        let sum: u64 = self.win.iter().sum();
        sum as f64 / self.win.len() as f64 * 2.0
    }
    /// 是否空手（账本里没有它持有的段）——可接新活。
    fn is_idle(&self, ledger: &Ledger, id: u32) -> bool {
        !self.dead && ledger.holder_span(id).is_none()
    }
}

/// worker 上报的事件。
enum Ev {
    /// (通道, n) —— 已写 n 字节（账本游标推进）。
    Written(u32, u64),
    /// 段完成（流到终点）。
    SpanDone(u32),
    /// 段弃置：余量交回账本（失败/僵尸），通道仍活。
    SpanGone(u32, String),
    /// 通道永久退出（段已随 SpanGone 交回）。
    ChanGone(u32, String),
}

/// 主循环下发给 worker 的指令。
enum Cmd {
    /// 下载 [from, to)。
    Download { from: u64, to: u64 },
    /// 段收缩到新终点（切尾；流到新终点自停）。
    Shrink { to: u64 },
}

/// 启动一次下载（后台任务，不阻塞 webui）。
pub fn start(url: String, path: String, log: LogFn) -> Result<(), String> {
    {
        let mut g = status_slot().lock().unwrap();
        if g.running {
            return Err("已有下载任务在跑".to_string());
        }
        *g = DownloadStatus {
            running: true,
            stage: "探测大小".to_string(),
            url: url.clone(),
            path: path.clone(),
            ..DownloadStatus::default()
        };
    }
    tokio::spawn(async move {
        if let Err(e) = run(&url, &path, &log).await {
            (log)(&format!("[下载器] {url} 失败: {e}"));
            set_status(|s| {
                s.running = false;
                s.stage = "失败".to_string();
                s.error = e;
            });
        }
    });
    Ok(())
}

async fn run(url: &str, path: &str, log: &LogFn) -> Result<(), String> {
    // ① 来源清单 + 探路。
    let mut mirrors: Vec<(String, String)> = crate::settings::worker_mirrors()
        .into_iter()
        .filter(|w| w.on && !w.invalid)
        .map(|w| (host_of(&w.url), mirror_url(&w.url, &w.template, url)))
        .collect();
    // 直连先跟跳到最终地址（github.com release → release-assets），否则直连只会拿到 302。
    let direct_url = resolve_final(url, log).await;
    if direct_url != url {
        (log)(&format!(
            "[下载器] 直连跟跳: {} -> {}",
            host_of(url),
            host_of(&direct_url)
        ));
    }
    mirrors.push(("直连".to_string(), direct_url));
    let probes = probe::probe_all(mirrors, log).await?;
    let win_probe = probes
        .iter()
        .find(|p| p.win)
        .ok_or_else(|| "探测无赢家".to_string())?;
    let total = win_probe.total;
    let head = win_probe.head.clone();
    if total == 0 {
        return Err("探测没拿到文件总大小".to_string());
    }
    if head.is_empty() {
        return Err("探测没拿到第一片".to_string());
    }

    // ② 目标 + 缓存 + 首片 + 账本。
    let full_path = target_path(path, url)?;
    cache::reset()?;
    (log)(&format!("[下载器] 落盘: {}", full_path.display()));
    std::fs::write(cache::part_path(0), &head).map_err(|e| format!("写首片失败: {e}"))?;
    let mut ledger = Ledger::new(head.len() as u64, total);

    // ③ K 与起步均分：账本注入分段，每源通道直接指派（起步不派发，均分即可）。
    let by_size = (total / INITIAL_PIECE).max(1) as usize;
    let k = crate::settings::download_threads() as usize;
    let max_chans = if k > 0 { k.min(MAX_K) } else { by_size.min(MAX_K) };
    let n0 = probes.len().min(max_chans);
    ledger.seed(
        deal_spans(head.len() as u64, total, n0 as u32)
            .into_iter()
            .map(|s| (s.start, s.end))
            .collect(),
    );
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 起步均分 {} 段 (K={max_chans})",
        head.len(),
        ledger.spans().len()
    ));

    // ④ 每源 1 条通道，直接指派起步段。
    let (ev_tx, mut ev_rx) = mpsc::channel::<Ev>(256);
    // 慢首包宽限：4×赢家首字节时间，下限 2s。
    let grace = Duration::from_millis(((win_probe.ramp_ms * 4) as u64).max(2000));
    let mut sources: Vec<Source> = probes
        .iter()
        .map(|p| Source {
            label: if p.host == "直连" {
                format!("直连 {}", p.ip)
            } else {
                p.host.clone()
            },
            dial_host: p.dial_host.clone(),
            url: p.url.clone(),
            ip: p.ip.clone(),
            dial_ms: p.dial_ms,
            ramp_ms: p.ramp_ms,
            fail_count: 0,
        })
        .collect();
    let mut chans: Vec<Chan> = Vec::new();
    let initial: Vec<(u64, u64)> = ledger
        .spans()
        .iter()
        .take(n0)
        .map(|s| (s.start, s.end))
        .collect();
    for (i, (start, end)) in initial.iter().enumerate() {
        let id = spawn_chan(&mut chans, &sources, i, &ev_tx, grace, log);
        assert!(ledger.assign(*start, id), "起步指派失败");
        let _ = chans[id as usize]
            .cmd_tx
            .send(Cmd::Download { from: *start, to: *end })
            .await;
    }
    set_status(|s| {
        s.stage = "下载中".to_string();
        s.total = total;
        s.done = head.len() as u64;
        s.channels = chans
            .iter()
            .map(|c| ChannelInfo {
                label: c.label.clone(),
                done: 0,
                alive: true,
            })
            .collect();
    });

    // ⑤ 主循环：事件进账本，规则出指令。
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
    let mut revive_attempts = 0u32;
    loop {
        tokio::select! {
            ev = ev_rx.recv() => {
                match ev {
                    Some(e) => {
                        apply_event(&mut ledger, &mut chans, &mut sources, e, log);
                        // 事件驱动派发：有通道空手且有无主块 → 立刻按公式派（不等 tick）。
                        dispatch_idle(
                            &mut ledger, &mut chans, &mut sources, &ev_tx, grace, max_chans, log,
                        );
                        if ledger.is_complete() {
                            break;
                        }
                    }
                    None => {
                        // 全部 worker 退出且事件流关闭：完成或全灭，交 tick 分支处理。
                    }
                }
            }
            _ = ticker.tick() => {
                // 结算本 tick：窗口入列、速率、冻结计数。
                for (i, c) in chans.iter_mut().enumerate() {
                    let out = c.tick_out;
                    c.win.push_back(out);
                    while c.win.len() > WINDOW_TICKS {
                        c.win.pop_front();
                    }
                    c.tick_out = 0;
                    let busy = ledger.holder_span(i as u32).is_some();
                    if busy && out == 0 {
                        c.stall += 1;
                    } else {
                        c.stall = 0;
                    }
                }
                let done = ledger.done();
                let total_speed: u64 = chans
                    .iter()
                    .enumerate()
                    .filter(|(i, c)| !c.dead && ledger.holder_span(*i as u32).is_some())
                    .map(|(_, c)| c.rate() as u64)
                    .sum();
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    s.speed = total_speed;
                    for (i, ci) in s.channels.iter_mut().enumerate() {
                        if let Some(c) = chans.get(i) {
                            ci.done = c.written;
                            ci.alive = !c.dead;
                        }
                    }
                });
                // 完成：账本清零。
                if ledger.is_complete() {
                    break;
                }
                // 长时间零进展：全卡死就判失败，不无限空转。
                if done > last_done {
                    last_done = done;
                    no_progress_rounds = 0;
                } else {
                    no_progress_rounds += 1;
                    if no_progress_rounds >= NO_PROGRESS_ROUNDS {
                        abort_all(&mut chans);
                        return Err(format!(
                            "长时间无进展（{} 轮约 {} 秒落盘停在 {}B）",
                            no_progress_rounds,
                            no_progress_rounds * 3 / 2,
                            done
                        ));
                    }
                }
                (log)(&format!(
                    "[下载器] {done}/{total}B, {total_speed}B/s, 活通道 {}, 剩余 {}B",
                    chans.iter().filter(|c| !c.dead).count(),
                    ledger.remaining()
                ));
                let r = ledger.remaining();
                // 规则① 修正：水位填充切尾（不增减通道），尾巴走派发公式。
                rebalance(
                    &mut ledger, &mut chans, &mut sources, &ev_tx, grace, r, max_chans, log,
                );
                // 规则①b 冻结回收：忙通道连续 STALL_CUT_TICKS 零产出（本段已有
                // 产出，连接已废）→ 整段剩余交回派发，健康通道接管，不等持有者死。
                {
                    let mut frozen: Vec<(u32, Tail)> = Vec::new();
                    for (i, c) in chans.iter().enumerate() {
                        if c.dead || c.stall < STALL_CUT_TICKS {
                            continue;
                        }
                        let Some((_s, e, cur)) = ledger.holder_span(i as u32) else {
                            continue;
                        };
                        if e > cur && cur > _s {
                            let tail = ledger.shrink(i as u32, cur);
                            frozen.push((i as u32, tail));
                        }
                    }
                    if !frozen.is_empty() {
                        for (id, tail) in &frozen {
                            dispatch_tail(
                                &mut ledger, &mut chans, &mut sources, *tail, &ev_tx,
                                grace, max_chans, log,
                            );
                            chans[*id as usize].stall = 0;
                        }
                        (log)(&format!(
                            "[下载器] 冻结回收: {} 段零产出交回派发",
                            frozen.len()
                        ));
                    }
                }
                // 规则② 扩容：live < K → 每忙通道切一半产活，逐块派发公式。
                expand(
                    &mut ledger, &mut chans, &mut sources, &ev_tx, grace, max_chans, log,
                );
                // 规则③ 全灭兜底：还有活但一条活通道都没有，计次重开，超限失败。
                if !chans.iter().any(|c| !c.dead) {
                    revive_attempts += 1;
                    if revive_attempts > 30 {
                        abort_all(&mut chans);
                        return Err("所有通道都建不起来，下载失败".to_string());
                    }
                    expand(
                        &mut ledger, &mut chans, &mut sources, &ev_tx, grace, max_chans, log,
                    );
                } else {
                    revive_attempts = 0;
                }
            }
        }
    }

    // ⑥ 收尾：账本清零即无在写字节，worker 自会停，兜底掐一遍再合并。
    abort_all(&mut chans);
    let written = cache::merge(&full_path)?;
    if written != total {
        return Err(format!("合并大小 {written} != 总大小 {total}"));
    }
    (log)(&format!("[下载器] 完成: {} ({written}B)", full_path.display()));
    set_status(|s| {
        s.running = false;
        s.stage = "完成".to_string();
        s.done = total;
        s.percent = 100.0;
        for c in s.channels.iter_mut() {
            c.alive = false;
        }
    });
    Ok(())
}

/// 事件进账本 + 通道侧统计。
fn apply_event(
    ledger: &mut Ledger,
    chans: &mut [Chan],
    sources: &mut [Source],
    ev: Ev,
    log: &LogFn,
) {
    match ev {
        Ev::Written(id, n) => {
            ledger.written(id, n);
            if let Some(c) = chans.get_mut(id as usize) {
                c.written += n;
                c.tick_out += n;
            }
        }
        Ev::SpanDone(id) => {
            ledger.complete_span(id);
        }
        Ev::SpanGone(id, why) => {
            ledger.release(id);
            if let Some(c) = chans.get(id as usize) {
                sources[c.src].fail_count += 1;
                (log)(&format!("[下载器] {} 弃段: {why}", c.label));
            }
        }
        Ev::ChanGone(id, why) => {
            ledger.release(id);
            if let Some(c) = chans.get_mut(id as usize) {
                c.dead = true;
                sources[c.src].fail_count += 1;
                (log)(&format!("[下载器] {} 通道退出: {why}", c.label));
            }
        }
    }
}

/// 事件驱动派发：有空闲通道且有无主块 → 按公式派（不等 tick）。
fn dispatch_idle(
    ledger: &mut Ledger,
    chans: &mut Vec<Chan>,
    sources: &mut [Source],
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    k: usize,
    log: &LogFn,
) {
    while let Some((start, end, _cursor)) = ledger.largest_unowned() {
        if !dispatch_tail(
            ledger,
            chans,
            sources,
            Tail { start, end },
            ev_tx,
            grace,
            k,
            log,
        ) {
            break;
        }
    }
}

/// 规则① 修正：水位填充切尾（不增减通道），尾巴走派发公式。
#[allow(clippy::too_many_arguments)]
fn rebalance(
    ledger: &mut Ledger,
    chans: &mut Vec<Chan>,
    sources: &mut [Source],
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    total_remaining: u64,
    k: usize,
    log: &LogFn,
) {
    let cands: Vec<schedule::ChanView> = chans
        .iter()
        .enumerate()
                        .filter(|(_i, c)| !c.dead && c.rate() > 0.0)
        .filter_map(|(i, c)| {
            let (start, end, cursor) = ledger.holder_span(i as u32)?;
            let _ = start;
            Some(schedule::ChanView {
                id: i as u32,
                speed: c.rate(),
                remain: end - cursor,
                pos: cursor,
            })
        })
        .collect();
    let cuts = plan_cuts(&cands, total_remaining);
    if cuts.is_empty() {
        return;
    }
    let mut n = 0usize;
    for (id, cut) in cuts {
        let tail = ledger.shrink(id, cut);
        if tail.len() > 0 {
            if let Some(c) = chans.get_mut(id as usize) {
                let _ = c.cmd_tx.try_send(Cmd::Shrink { to: cut });
            }
            dispatch_tail(ledger, chans, sources, tail, ev_tx, grace, k, log);
            n += 1;
        }
    }
    if n > 0 {
        (log)(&format!("[下载器] 水位再平衡: {n} 条超载切尾, 剩余 {total_remaining}B"));
    }
}

/// 规则② 扩容：live < K → 每忙通道剩余 ≥ 2×MIN_KEEP 的各切一半产活，
/// 逐块走派发公式（所有空闲 + 所有未建立一起比 ect，未建立赢就建）。
fn expand(
    ledger: &mut Ledger,
    chans: &mut Vec<Chan>,
    sources: &mut [Source],
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    k: usize,
    log: &LogFn,
) {
    let live = chans.iter().filter(|c| !c.dead).count();
    if live >= k {
        return;
    }
    let mut spawns = 0usize;
    {
        let mut produced: Vec<Tail> = Vec::new();
        for i in 0..chans.len() {
            if chans[i].dead {
                continue;
            }
            let Some((_start, end, cursor)) = ledger.holder_span(i as u32) else {
                continue;
            };
            let remain = end - cursor;
            if remain < schedule::MIN_KEEP * 2 {
                continue;
            }
            let mid = cursor + remain / 2;
            let tail = ledger.shrink(i as u32, mid);
            if tail.len() > 0 {
                if let Some(c) = chans.get_mut(i) {
                    let _ = c.cmd_tx.try_send(Cmd::Shrink { to: mid });
                }
                produced.push(tail);
            }
        }
        // 逐块派发（大块优先）。
        produced.sort_by_key(|t| std::cmp::Reverse(t.len()));
        for tail in produced {
            if dispatch_tail(ledger, chans, sources, tail, ev_tx, grace, k, log) {
                spawns += 1;
            }
        }
    }
    if spawns > 0 {
        let live = chans.iter().filter(|c| !c.dead).count();
        (log)(&format!("[下载器] 扩容: +{spawns} → {live} 条 (K={k})"));
    }
}

/// 派发一块尾巴：先插回账本为无主段（账本外无栖息地），再所有空闲通道 +
/// 所有未建立通道一起比 ect，最小者胜；未建立的赢了就当场建。
/// 无候选（全无样本）→ 尾巴留在账本，等下轮有样本再派。
/// （chans 传 Vec：要往里 spawn。）
#[allow(clippy::too_many_arguments, clippy::ptr_arg)]
fn dispatch_tail(
    ledger: &mut Ledger,
    chans: &mut Vec<Chan>,
    sources: &mut [Source],
    tail: Tail,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    k: usize,
    log: &LogFn,
) -> bool {
    if tail.len() == 0 {
        return true;
    }
    ledger.insert_unowned(tail.start, tail.end);
    let (start, end, cursor) = ledger
        .spans()
        .iter()
        .find(|s| s.start == tail.start)
        .map(|s| (s.start, s.end, s.cursor))
        .unwrap_or((tail.start, tail.end, tail.start));
    let piece = end - cursor;
    // 空闲通道候选：活着、账本里无持有段、有速度样本。
    let idle: Vec<(u32, f64, u64)> = chans
        .iter()
        .enumerate()
        .filter(|(i, c)| c.is_idle(ledger, *i as u32) && c.rate() > 0.0)
        .map(|(i, c)| (i as u32, c.rate(), sources[c.src].ramp_ms))
        .collect();
    // 未建立通道候选：live<K 且 fail 未超限的源；估速 = 该源边际容量。
    let live = chans.iter().filter(|c| !c.dead).count();
    let build: Vec<(usize, f64, u64, u64)> = if live < k {
        sources
            .iter()
            .enumerate()
            .filter(|(_si, s)| s.fail_count < SOURCE_FAIL_CAP)
            .map(|(si, s)| {
                let total_out: f64 = chans
                    .iter()
                    .filter(|c| c.src == si && !c.dead)
                    .map(|c| c.rate())
                    .sum();
                let live_s = chans
                    .iter()
                    .filter(|c| c.src == si && !c.dead)
                    .count();
                // 边际容量：源总产出 ÷ (现有通道+1)——同源每加一条，
                // 分到的是被摊薄的人均，不是又一份满速。
                (si, total_out / (live_s + 1) as f64, s.ramp_ms, s.dial_ms)
            })
            .collect()
    } else {
        Vec::new()
    };
    match plan_dispatch(piece, &idle, &build) {
        Some(Assignee::Chan(id)) => {
            if ledger.assign(start, id) {
                if let Some(c) = chans.get_mut(id as usize) {
                    let _ = c.cmd_tx.try_send(Cmd::Download { from: cursor, to: end });
                }
                true
            } else {
                false
            }
        }
        Some(Assignee::Build(si)) => {
            let id = spawn_chan(chans, sources, si, ev_tx, grace, log);
            if ledger.assign(start, id) {
                if let Some(c) = chans.get_mut(id as usize) {
                    let _ = c.cmd_tx.try_send(Cmd::Download { from: cursor, to: end });
                }
                true
            } else {
                false
            }
        }
        None => false,
    }
}

/// 新建一条通道：挂在指定来源下，用该来源的记忆 IP。
/// （chans 传 Vec：要往里推。）
#[allow(clippy::ptr_arg)]
fn spawn_chan(
    chans: &mut Vec<Chan>,
    sources: &[Source],
    src: usize,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    log: &LogFn,
) -> u32 {
    let s = &sources[src];
    let id = chans.len() as u32;
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(8);
    let handle = tokio::spawn(worker(
        id,
        s.dial_host.clone(),
        s.url.clone(),
        s.ip.clone(),
        grace,
        cmd_rx,
        ev_tx.clone(),
        log.clone(),
    ));
    chans.push(Chan {
        src,
        label: s.label.clone(),
        cmd_tx,
        dead: false,
        written: 0,
        win: VecDeque::new(),
        tick_out: 0,
        stall: 0,
        handle: Some(handle),
    });
    (log)(&format!("[下载器] 新建通道 {} (ip {})", s.label, s.ip));
    id
}

/// 掐掉所有 worker（下载结束/失败时；worker 平时自己停，这里是兜底）。
fn abort_all(chans: &mut [Chan]) {
    for c in chans.iter_mut() {
        if let Some(h) = c.handle.take() {
            h.abort();
        }
    }
}

/// 建连：表内按记忆 IP 直拨，表外走系统 DNS。
async fn open_chan(dial_host: &str, ip: &str, log: &LogFn) -> Result<H1Channel, String> {
    if h1_channel::candidate_ips(dial_host).is_some() {
        h1_channel::open_at(ip, log).await
    } else {
        h1_channel::open_by_name(dial_host, log).await
    }
}

/// Range 请求（origin-form + Host 头）。
fn range_req(
    dial_host: &str,
    url: &str,
    from: u64,
    to: u64,
) -> Result<hyper::Request<crate::server::protocol::BoxBody>, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("URL 解析失败: {e}"))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    hyper::Request::builder()
        .method(http::Method::GET)
        .uri(pq)
        .header(http::header::HOST, dial_host)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(http::header::RANGE, format!("bytes={from}-{}", to - 1))
        .body(crate::server::protocol::empty_body())
        .map_err(|e| format!("请求构造失败: {e}"))
}

/// 一条常驻通道：收指令 → Range 下载 → 事件上报。无调度状态，无影子。
#[allow(clippy::too_many_arguments)]
async fn worker(
    id: u32,
    dial_host: String,
    url: String,
    ip: String,
    grace: Duration,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    ev: mpsc::Sender<Ev>,
    log: LogFn,
) {
    let mut conn: Option<H1Channel> = None;
    let mut failures = 0u32;
    'outer: loop {
        // 等指令。通道被 abort → recv 错误 → 退出。
        let Some(Cmd::Download { from, to }) = cmd_rx.recv().await else {
            return;
        };
        let (mut file, have) = match cache::open_part_append(from) {
            Ok(v) => v,
            Err(e) => {
                let _ = ev.send(Ev::ChanGone(id, e)).await;
                return;
            }
        };
        let mut pos = from + have;
        if pos >= to {
            let _ = ev.send(Ev::SpanDone(id)).await;
            continue;
        }
        let mut batch: u64 = 0;
        let mut got = 0u64;
        let mut last_byte = Instant::now();
        let mut reconnects = 0u32;
        let span_t0 = Instant::now();
        // 段内（重）请求循环：静默重连回到这里，从 pos 重新请求，段不变。
        'span: loop {
            if pos >= to {
                let _ = ev.send(Ev::SpanDone(id)).await;
                continue 'outer;
            }
            if conn.is_none() {
                match open_chan(&dial_host, &ip, &log).await {
                    Ok(c) => conn = Some(c),
                    Err(e) => {
                        failures += 1;
                        if failures > MAX_FAILURES {
                            let _ = ev.send(Ev::ChanGone(id, format!("建连失败: {e}"))).await;
                            return;
                        }
                        tokio::time::sleep(RETRY_DELAY).await;
                        continue 'span;
                    }
                }
            }
            let ch = conn.as_mut().unwrap();
            let Ok(req) = range_req(&dial_host, &url, pos, to) else {
                let _ = ev.send(Ev::ChanGone(id, "请求构造失败".to_string())).await;
                return;
            };
            let resp = match ch.send(req, HEAD_BUDGET).await {
                Ok(r) => r,
                Err(e) => {
                    conn = None;
                    failures += 1;
                    if failures > MAX_FAILURES {
                        let _ = ev.send(Ev::ChanGone(id, format!("请求失败: {e}"))).await;
                        return;
                    }
                    continue 'span;
                }
            };
            if resp.status() != http::StatusCode::PARTIAL_CONTENT {
                let status = resp.status();
                let _ = ev.send(Ev::SpanGone(id, format!("期望 206, 实得 {status}"))).await;
                let _ = ev.send(Ev::ChanGone(id, format!("期望 206, 实得 {status}"))).await;
                return;
            }
            let mut body = resp.into_body();
            let mut end = to;
            'stream: loop {
                tokio::select! {
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(Cmd::Shrink { to: new_end }) => {
                                end = new_end.min(end);
                                if pos > end {
                                    // 多写的帧尾截掉（账本侧已钳游标）。
                                    let keep = end - from;
                                    if file.set_len(keep).is_ok() {
                                        let _ = file.seek(SeekFrom::Start(keep));
                                    }
                                    pos = end;
                                    got = got.min(pos - from);
                                }
                                if pos >= end {
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                    let _ = ev.send(Ev::SpanDone(id)).await;
                                    continue 'outer;
                                }
                            }
                            Some(Cmd::Download { .. }) => {}
                            None => {
                                if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                return;
                            }
                        }
                    }
                    frame = body.frame() => {
                        match frame {
                            Some(Ok(f)) => {
                                let Some(d) = f.data_ref() else { continue };
                                if d.is_empty() { continue; }
                                let n = (d.len() as u64).min(end - pos) as usize;
                                if let Err(e) = file.write_all(&d[..n]) {
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                    let _ = ev.send(Ev::SpanGone(id, format!("写盘失败 {e}"))).await;
                                    let _ = ev.send(Ev::ChanGone(id, format!("写盘失败 {e}"))).await;
                                    return;
                                }
                                pos += n as u64;
                                got += n as u64;
                                batch += n as u64;
                                last_byte = Instant::now();
                                failures = 0;
                                if batch >= REPORT_BYTES {
                                    let _ = ev.send(Ev::Written(id, batch)).await;
                                    batch = 0;
                                }
                                if pos >= end {
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                    let _ = ev.send(Ev::SpanDone(id)).await;
                                    continue 'outer;
                                }
                            }
                            Some(Err(e)) => {
                                conn = None;
                                failures += 1;
                                if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                batch = 0;
                                if failures > MAX_FAILURES {
                                    let _ = ev.send(Ev::SpanGone(id, format!("流中断: {e}"))).await;
                                    let _ = ev.send(Ev::ChanGone(id, format!("流中断: {e}"))).await;
                                    return;
                                }
                                break 'stream;
                            }
                            None => {
                                conn = None;
                                failures += 1;
                                if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                batch = 0;
                                if failures > MAX_FAILURES {
                                    let _ = ev.send(Ev::ChanGone(id, "服务器提前关流".to_string())).await;
                                    return;
                                }
                                break 'stream;
                            }
                        }
                    }
                    _ = tokio::time::sleep(STALL_RECONNECT) => {
                        let silent = last_byte.elapsed();
                        if got == 0 {
                            // 首字节前：宽限内等待；超宽限重连；重连两次仍零字节 → 僵尸。
                            if reconnects >= 2 && span_t0.elapsed().as_secs() >= ZOMBIE_SECS {
                                if batch > 0 { let _ = ev.send(Ev::Written(id, batch)).await; }
                                let _ = ev.send(Ev::SpanGone(id, "本段超时零字节, 判僵尸".to_string())).await;
                                let _ = ev.send(Ev::ChanGone(id, "本段超时零字节, 判僵尸".to_string())).await;
                                return;
                            }
                            if silent >= grace {
                                reconnects += 1;
                                conn = None;
                                break 'stream;
                            }
                        } else if silent >= STALL_RECONNECT {
                            conn = None;
                            break 'stream;
                        }
                    }
                }
            }
        }
    }
}