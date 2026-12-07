//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! ① 探路：8KB 并发，首字节赢，其余掐断；建连成功的来源（镜像+直连）全部留用。
//! ② 三步模型：起步按来源数均分大段（测速可靠）→ 修正每 tick 跑（水位填充切尾，
//!    快源多拿慢源少拿）→ 扩容按 UI 线程数 K 补满（切大段半/领队尾，直到分够）。
//! ③ 单写者：一段任一时刻只有一个通道在写；切尾 = 下调 end 原子量，通道流到
//!    新 end 自停，尾巴入队归别人；断点 = part 文件长度，cache/merge 零改动。
//! ④ 全部落盘后按起点合并、校验。

pub(crate) mod cache;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod schedule;

use crate::robot::h1_channel::{self, H1Channel};
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use schedule::{plan_cuts, pick_source, deal_spans, ChanView, Span};
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 巡检周期。
const TICK: Duration = Duration::from_millis(500);
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// worker 静默多久重连（有数据流之后；首字节前用更宽的宽限）。
const STALL_RECONNECT: Duration = Duration::from_secs(2);
/// 领段后无空闲通道可让时，worker 空转再看队列的间隔。
const IDLE_LOOK: Duration = Duration::from_millis(200);
/// 一条通道连续失败（建连/断流）这么多次就报死；有进展即清零。
const MAX_FAILURES: u32 = 5;
/// 失败重试间隔。
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// 僵尸判定：本段 0 字节且已重连 2 次仍无首字节、握段超此时限 → 弃段报死。
const ZOMBIE_SECS: u64 = 4;
/// 来源连续失败这么多次就不再给它加新通道。
const SOURCE_FAIL_CAP: u32 = 3;
/// K 缺省自动时的硬上限（settings.downloadThreads 可压到 ≤32）。
pub(crate) const MAX_K: usize = 32;
/// 自动 K 的最小摊粒：每 64KB 最多一条通道（小文件不多开）。
const INITIAL_PIECE: u64 = 64 * 1024;
/// 冻结段回收：忙通道连续这么多 tick 零进度（约 3 秒，期间 worker 已自重连一次）
/// 且本段已有产出 → 整段剩余割给队列，不再等持有者慢慢死。
const STALL_CUT_TICKS: u32 = 6;
/// 扩容只为不小于此的块开新通道（碎尾留给现有通道消化，不为一口碎肉开连接）。
const EXPAND_MIN_PIECE: u64 = 1024 * 1024;
/// 扩容切大段的下限：剩余不足两倍此值的段不再切。
const EXPAND_MIN_CUT: u64 = 1024 * 1024;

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
    /// 总速度（字节/秒，各在跑通道 EWMA 之和）。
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
    /// 连续失败次数（超过上限不再给它加通道）。
    fail_count: u32,
}

/// 一条通道在主循环侧的状态（运行真相在原子量与尾巴队列里）。
struct Chan {
    src: usize,
    label: String,
    /// 累计已传字节（worker 实时累加，UI 用）。
    sent: Arc<AtomicU64>,
    /// 当前段已下到哪（段内绝对偏移）。
    pos: Arc<AtomicU64>,
    /// 当前段终点（主循环切尾时下调，worker 每帧自查）。
    end: Arc<AtomicU64>,
    /// 当前段起点（worker 领段登记；主循环用于识别段切换）。
    span_start: Arc<AtomicU64>,
    /// 本段已下载字节（worker 领段清零、每帧更新；速度计量用，跳变免疫）。
    span_got: Arc<AtomicU64>,
    /// tick 间 span_got 增量的 EWMA：对突发限速反应快，供修正与 UI。
    ewma: f64,
    /// 上次 tick 的段内进度快照。
    last_got: u64,
    /// 上次 tick 的段身份（起点）。
    last_span: u64,
    /// 忙碌但连续零进度的 tick 数（冻结段回收判据）。
    stall_ticks: u32,
    /// 定向派发信箱：修正/扩容切下的段指名投递，worker 轮询取走。
    mail: Arc<Mutex<Option<Span>>>,
    dead: bool,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Chan {
    fn live_remain(&self) -> u64 {
        if self.dead {
            0
        } else {
            self.end.load(Ordering::Relaxed).saturating_sub(self.pos.load(Ordering::Relaxed))
        }
    }
}

/// worker 报死消息。
enum Msg {
    /// (通道号, 原因)。段余量由主循环统一入队。
    Dead(u32, String),
}

/// 主循环与 worker 共享的运行时句柄束。
struct Rt {
    queue: Arc<Mutex<VecDeque<Span>>>,
    all_done: Arc<AtomicBool>,
    dead: mpsc::Sender<Msg>,
    /// 首字节宽限：max(2s, 4×赢家首字节时间)。
    grace: Duration,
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
    let win = probes
        .iter()
        .find(|p| p.win)
        .ok_or_else(|| "探测无赢家".to_string())?;
    let total = win.total;
    let head = win.head.clone();
    if total == 0 {
        return Err("探测没拿到文件总大小".to_string());
    }
    if head.is_empty() {
        return Err("探测没拿到第一片".to_string());
    }

    // ② 目标 + 缓存 + 首片。
    let full_path = target_path(path, url)?;
    cache::reset()?;
    (log)(&format!("[下载器] 落盘: {}", full_path.display()));
    std::fs::write(cache::part_path(0), &head).map_err(|e| format!("写首片失败: {e}"))?;

    // ③ K 与起步均分。
    let by_size = (total / INITIAL_PIECE).max(1) as usize;
    let k = crate::settings::download_threads() as usize;
    let max_chans = if k > 0 { k.min(MAX_K) } else { by_size.min(MAX_K) };
    let n0 = probes.len().min(max_chans);
    let spans = deal_spans(head.len() as u64, total, n0 as u32);
    let (dead_tx, mut dead_rx) = mpsc::channel::<Msg>(64);
    // 慢首包宽限：抢占宽限（2×赢家首字节时间）的两倍，下限 2s。
    let rt = Arc::new(Rt {
        queue: Arc::new(Mutex::new(spans.iter().copied().collect())),
        all_done: Arc::new(AtomicBool::new(false)),
        dead: dead_tx,
        grace: Duration::from_millis(((win.ramp_ms * 4) as u64).max(2000)),
    });
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 起步均分 {} 段 (K={max_chans})",
        head.len(),
        spans.len()
    ));

    // ④ 每源 1 条通道（K < 源数时取前 K 个源）。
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
            fail_count: 0,
        })
        .collect();
    let mut chans: Vec<Chan> = Vec::new();
    for (i, _) in probes.iter().enumerate().take(n0) {
        spawn_chan(&mut chans, &sources, i, &rt, log);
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

    // ⑤ 主循环。
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
    let mut revive_attempts = 0u32;
    // 无样本轮转游标（扩容选源用）。
    let mut rr = 0usize;
    loop {
        tokio::select! {
            msg = dead_rx.recv() => {
                if let Some(Msg::Dead(id, err)) = msg {
                    let c = &chans[id as usize];
                    let (p, e, src, label) = (
                        c.pos.load(Ordering::Relaxed),
                        c.end.load(Ordering::Relaxed),
                        c.src,
                        c.label.clone(),
                    );
                    chans[id as usize].dead = true;
                    sources[src].fail_count += 1;
                    if p < e {
                        rt.queue.lock().unwrap().push_back(Span { start: p, end: e });
                    }
                    (log)(&format!("[下载器] {label} 通道退出: {err}"));
                }
            }
            _ = ticker.tick() => {
                // 采样（队列锁内读，防中途 pop 造成 R 失真）+ UI。
                let (r, per, busy) = {
                    let q = rt.queue.lock().unwrap();
                    let q_bytes: u64 = q.iter().map(|s| s.len()).sum();
                    let mut inflight = 0u64;
                    let mut per = Vec::with_capacity(chans.len());
                    let mut busy = Vec::with_capacity(chans.len());
                    for c in chans.iter() {
                        let remain = c.live_remain();
                        inflight += remain;
                        per.push((c.sent.load(Ordering::Relaxed), !c.dead));
                        busy.push(!c.dead && remain > 0);
                    }
                    (q_bytes + inflight, per, busy)
                };
                // EWMA 快反应速度。计量用 span 内进度 got（换段清零、段内单调）：
                // 同段取差值；换段则新段的 got 全记本 tick——那些字节此前从未被
                // 计入，总量因此恒精确，pos 的段间跳变不再污染速度。
                let mut total_speed = 0u64;
                for (i, c) in chans.iter_mut().enumerate() {
                    let g_now = c.span_got.load(Ordering::Relaxed);
                    let ss = c.span_start.load(Ordering::Relaxed);
                    let dbytes = if ss == c.last_span {
                        g_now.saturating_sub(c.last_got)
                    } else {
                        g_now
                    };
                    c.last_span = ss;
                    c.last_got = g_now;
                    if !busy[i] {
                        c.ewma = 0.0;
                        c.stall_ticks = 0;
                        continue;
                    }
                    if dbytes == 0 {
                        c.stall_ticks += 1;
                    } else {
                        c.stall_ticks = 0;
                    }
                    c.ewma = c.ewma * 0.7 + (dbytes as f64 * 2.0) * 0.3;
                    total_speed += c.ewma as u64;
                }
                let done = total.saturating_sub(r);
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    s.speed = total_speed;
                    for (i, ci) in s.channels.iter_mut().enumerate() {
                        if let Some(&(d, alive)) = per.get(i) {
                            ci.done = d;
                            ci.alive = alive;
                        }
                    }
                });
                // 完成：队列空且全部段流到终点。
                if r == 0 {
                    rt.all_done.store(true, Ordering::SeqCst);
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
                    "[下载器] {done}/{total}B, {total_speed}B/s, 活通道 {}, 剩余 {r}B",
                    per.iter().filter(|(_, a)| *a).count()
                ));
                // 规则① 修正：水位填充切尾（不增减通道）。
                rebalance(&rt, &chans, r, log);
                // 规则①b 冻结段回收：忙通道连续 STALL_CUT_TICKS 零进度（本段已有
                // 产出，连接已废）→ 整段剩余割掉定向交接，健康通道接管，不等持有者死。
                {
                    let frozen: Vec<(usize, Span)> = chans
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| !c.dead && c.stall_ticks >= STALL_CUT_TICKS)
                        .filter_map(|(i, c)| {
                            let p = c.pos.load(Ordering::Relaxed);
                            let e = c.end.load(Ordering::Relaxed);
                            (e > p && c.span_got.load(Ordering::Relaxed) > 0)
                                .then_some((i, Span { start: p, end: e }))
                        })
                        .collect();
                    if !frozen.is_empty() {
                        for (i, span) in &frozen {
                            let c = &mut chans[*i];
                            c.end.store(span.start, Ordering::Relaxed);
                            c.stall_ticks = 0;
                            hand_off(&rt, &chans, *span);
                        }
                        (log)(&format!(
                            "[下载器] 冻结回收: {} 段零进度割回队列",
                            frozen.len()
                        ));
                    }
                }
                // 规则② 扩容：live < K 且有活可分 → 一次补满。
                expand(&rt, &mut chans, &mut sources, max_chans, &mut rr, log);
                // 规则③ 全灭兜底：还有活但一条活通道都没有，计次重开，超限失败。
                if !chans.iter().any(|c| !c.dead) {
                    revive_attempts += 1;
                    if revive_attempts > 30 {
                        abort_all(&mut chans);
                        return Err("所有通道都建不起来，下载失败".to_string());
                    }
                    expand(&rt, &mut chans, &mut sources, max_chans, &mut rr, log);
                } else {
                    revive_attempts = 0;
                }
            }
        }
    }

    // ⑥ 收尾：R==0 时没有在写的字节，worker 会自行退出，这里兜底掐一遍再合并。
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

/// 长时间零进展判失败（120 轮 × 0.5s = 60s）。
const NO_PROGRESS_ROUNDS: u32 = 120;

/// 掐掉所有 worker（下载结束/失败时；worker 平时自己退，这里是兜底）。
fn abort_all(chans: &mut [Chan]) {
    for c in chans.iter_mut() {
        if let Some(h) = c.handle.take() {
            h.abort();
        }
    }
}

/// 规则① 修正：水位填充切尾。理想剩余 Rᵢ* = R·vᵢ/Σv，超 Rᵢ*×1.3 的通道把
/// end 下调到 pos+Rᵢ*，尾巴入队（空闲通道领，或触发扩容）。不增减通道。
/// 尾巴交接：优先定向派给最快的空闲通道（ect = piece/v，立即接力零建连），
/// 没有能接的空闲才入队（等其它通道自取或扩容建新）。
/// 定向 = 写信箱 + 立刻登记 pos/end（主循环的 R 当场可见，不会提前判完成）。
fn hand_off(rt: &Rt, chans: &[Chan], span: Span) -> bool {
    let mut best: Option<(usize, f64)> = None;
    for (i, c) in chans.iter().enumerate() {
        if c.dead {
            continue;
        }
        // 空闲 = 段间（pos == end）；在跑的不接。
        let p = c.pos.load(Ordering::Relaxed);
        let e = c.end.load(Ordering::Relaxed);
        if e > p {
            continue;
        }
        if best.map(|(_, bv)| c.ewma > bv).unwrap_or(true) {
            best = Some((i, c.ewma));
        }
    }
    let Some((i, _)) = best else {
        rt.queue.lock().unwrap().push_back(span);
        return false;
    };
    let c = &chans[i];
    c.mail.lock().unwrap().replace(span);
    c.span_start.store(span.start, Ordering::Relaxed);
    c.pos.store(span.start, Ordering::Relaxed);
    c.end.store(span.end, Ordering::Relaxed);
    c.span_got.store(0, Ordering::Relaxed);
    true
}

fn rebalance(
    rt: &Rt,
    chans: &[Chan],
    total_remaining: u64,
    log: &LogFn,
) {
    let cands: Vec<ChanView> = chans
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.dead && c.ewma > 0.0)
        .map(|(i, c)| ChanView {
            id: i as u32,
            ewma: c.ewma,
            pos: c.pos.load(Ordering::Relaxed),
            end: c.end.load(Ordering::Relaxed),
        })
        .collect();
    let cuts = plan_cuts(&cands, total_remaining);
    if cuts.is_empty() {
        return;
    }
    let mut n = 0usize;
    for (id, cut) in cuts {
        let c = &chans[id as usize];
        let old = c.end.load(Ordering::Relaxed);
        if cut < old {
            c.end.store(cut, Ordering::Relaxed);
            hand_off(rt, chans, Span { start: cut, end: old });
            n += 1;
        }
    }
    if n > 0 {
        (log)(&format!("[下载器] 水位再平衡: {n} 条超载切尾, 剩余 {total_remaining}B"));
    }
}

/// 规则② 扩容：live < K 且有配得上一条通道的活（≥EXPAND_MIN_PIECE 的队尾，
/// 或可切出这么大半段的段）→ 一次补满。选源比例公平（估速/(现有+1) 最大者），
/// 无样本时轮转分散，不用假速度、不赢家通吃。
/// （chans 传 Vec 是因为 spawn_chan 要往里推；本函数自身只读。）
#[allow(clippy::ptr_arg)]
fn expand(
    rt: &Rt,
    chans: &mut Vec<Chan>,
    sources: &mut [Source],
    k: usize,
    rr: &mut usize,
    log: &LogFn,
) {
    let mut spawns = 0usize;
    loop {
        let live = chans.iter().filter(|c| !c.dead).count();
        if live >= k || spawns >= k {
            break;
        }
        // 有配得上一条通道的活？
        let has_work = {
            let mut q = rt.queue.lock().unwrap();
            let qmax = q.iter().map(|s| s.len()).max().unwrap_or(0);
            if qmax >= EXPAND_MIN_PIECE {
                true
            } else {
                // 队列没有大块：切最大段的一半（段也要够大才值得切）。
                let best = chans
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| !c.dead)
                    .map(|(i, c)| (i, c.live_remain()))
                    .filter(|(_, remain)| *remain >= EXPAND_MIN_CUT * 2)
                    .max_by_key(|(_, remain)| *remain);
                match best {
                    None => false,
                    Some((i, remain)) => {
                        let c = &chans[i];
                        let pos = c.pos.load(Ordering::Relaxed);
                        let mid = pos + remain / 2;
                        let old = c.end.load(Ordering::Relaxed);
                        if mid <= pos || mid >= old {
                            false
                        } else {
                            c.end.store(mid, Ordering::Relaxed);
                            q.push_back(Span { start: mid, end: old });
                            true
                        }
                    }
                }
            }
        };
        if !has_work {
            break;
        }
        // 建新通道前先比一场：空闲通道接力零建连，恒快于新建（你公式里
        // 「已建立 vs 未建立」那场）。有空闲在，活归它，不建。
        let has_idle = chans
            .iter()
            .any(|c| !c.dead && c.end.load(Ordering::Relaxed) == c.pos.load(Ordering::Relaxed));
        if has_idle {
            break;
        }
        // 各源：活通道数 + 估速（该源活通道 ewma 均速，无样本为 0）。
        let mut live_n = vec![0u32; sources.len()];
        for c in chans.iter().filter(|c| !c.dead) {
            live_n[c.src] += 1;
        }
        let samples: Vec<(f64, bool)> = sources
            .iter()
            .enumerate()
            .map(|(si, s)| {
                let same: Vec<f64> = chans
                    .iter()
                    .filter(|c| c.src == si && !c.dead && c.ewma > 0.0)
                    .map(|c| c.ewma)
                    .collect();
                let speed = if same.is_empty() {
                    0.0
                } else {
                    same.iter().sum::<f64>() / same.len() as f64
                };
                (speed, s.fail_count < SOURCE_FAIL_CAP)
            })
            .collect();
        let Some(si) = pick_source(&samples, &live_n, rr) else { break; };
        spawn_chan(chans, sources, si, rt, log);
        spawns += 1;
    }
    if spawns > 0 {
        let live = chans.iter().filter(|c| !c.dead).count();
        (log)(&format!("[下载器] 扩容: +{spawns} → {live} 条 (K={k})"));
    }
}

/// 新建一条通道：挂在指定来源下，用该来源的记忆 IP。
fn spawn_chan(
    chans: &mut Vec<Chan>,
    sources: &[Source],
    src: usize,
    rt: &Rt,
    log: &LogFn,
) -> u32 {
    let s = &sources[src];
    let id = chans.len() as u32;
    let sent = Arc::new(AtomicU64::new(0));
    let pos = Arc::new(AtomicU64::new(0));
    let end = Arc::new(AtomicU64::new(0));
    let span_start = Arc::new(AtomicU64::new(0));
    let span_got = Arc::new(AtomicU64::new(0));
    let mail = Arc::new(Mutex::new(None));
    let io = WorkerIo {
        queue: rt.queue.clone(),
        all_done: rt.all_done.clone(),
        dead: rt.dead.clone(),
        sent: sent.clone(),
        pos: pos.clone(),
        end: end.clone(),
        span_start: span_start.clone(),
        span_got: span_got.clone(),
        mail: mail.clone(),
        log: log.clone(),
    };
    let handle = tokio::spawn(worker(
        id,
        s.dial_host.clone(),
        s.url.clone(),
        s.ip.clone(),
        rt.grace,
        io,
    ));
    chans.push(Chan {
        src,
        label: s.label.clone(),
        sent,
        pos,
        end,
        span_start,
        span_got,
        mail,
        ewma: 0.0,
        last_got: 0,
        last_span: 0,
        stall_ticks: 0,
        dead: false,
        handle: Some(handle),
    });
    (log)(&format!("[下载器] 新建通道 {} (ip {})", s.label, s.ip));
    id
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

/// worker 依赖的一束共享句柄。
struct WorkerIo {
    queue: Arc<Mutex<VecDeque<Span>>>,
    all_done: Arc<AtomicBool>,
    dead: mpsc::Sender<Msg>,
    sent: Arc<AtomicU64>,
    pos: Arc<AtomicU64>,
    end: Arc<AtomicU64>,
    span_start: Arc<AtomicU64>,
    span_got: Arc<AtomicU64>,
    mail: Arc<Mutex<Option<Span>>>,
    log: LogFn,
}

/// 一条常驻通道：领段 → Range 下载 → 流到 end 自停 → 再领/待命。
/// 断点 = part 文件长度；静默超线自己重连（保段，从 pos 续传）；
/// 本段迟迟无首字节（僵尸）弃段报死，段余量由主循环入队。
async fn worker(
    id: u32,
    dial_host: String,
    url: String,
    ip: String,
    grace: Duration,
    io: WorkerIo,
) {
    let WorkerIo {
        queue,
        all_done,
        dead,
        sent,
        pos: pos_a,
        end: end_a,
        span_start: span_start_a,
        span_got: span_got_a,
        mail,
        log,
    } = io;
    let mut conn: Option<H1Channel> = None;
    let mut failures = 0u32;
    'outer: loop {
        // 领段：定向信箱优先（修正/扩容指名投递），没有才走队列。
        // 队列路径在锁内顺带查完工旗 + 立刻登记 pos/end，防主循环把 R 看成 0。
        let span = match mail.lock().unwrap().take() {
            Some(s) => Some(s),
            None => {
                let mut q = queue.lock().unwrap();
                if all_done.load(Ordering::SeqCst) {
                    return;
                }
                let s = q.pop_front();
                if let Some(s) = s {
                    pos_a.store(s.start, Ordering::Relaxed);
                    end_a.store(s.end, Ordering::Relaxed);
                    span_start_a.store(s.start, Ordering::Relaxed);
                    span_got_a.store(0, Ordering::Relaxed);
                }
                s
            }
        };
        let Some(span) = span else {
            tokio::time::sleep(IDLE_LOOK).await;
            continue;
        };
        // 断点 = part 文件长度。
        let (mut file, have) = match cache::open_part_append(span.start) {
            Ok(v) => v,
            Err(e) => {
                let _ = dead.send(Msg::Dead(id, e)).await;
                return;
            }
        };
        let mut pos = span.start + have;
        if pos >= span.end {
            continue;
        }
        pos_a.store(pos, Ordering::Relaxed);
        let mut got = 0u64;
        let mut last_byte = Instant::now();
        let span_t0 = Instant::now();
        let mut reconnects = 0u32;
        // 段内（重）请求循环：静默重连/切尾回到这里，从 pos 重新请求，段不变。
        'span: loop {
            let end_now = end_a.load(Ordering::Relaxed);
            if pos >= end_now {
                continue 'outer; // 段完成（含被切到头），领下一段。
            }
            if conn.is_none() {
                match open_chan(&dial_host, &ip, &log).await {
                    Ok(c) => conn = Some(c),
                    Err(e) => {
                        failures += 1;
                        if failures > MAX_FAILURES {
                            let _ = dead.send(Msg::Dead(id, format!("建连失败: {e}"))).await;
                            return;
                        }
                        tokio::time::sleep(RETRY_DELAY).await;
                        continue 'span;
                    }
                }
            }
            let ch = conn.as_mut().unwrap();
            let Ok(req) = range_req(&dial_host, &url, pos, end_now) else {
                let _ = dead.send(Msg::Dead(id, "请求构造失败".to_string())).await;
                return;
            };
            let resp = match ch.send(req, HEAD_BUDGET).await {
                Ok(r) => r,
                Err(e) => {
                    conn = None;
                    failures += 1;
                    if failures > MAX_FAILURES {
                        let _ = dead.send(Msg::Dead(id, format!("请求失败: {e}"))).await;
                        return;
                    }
                    continue 'span;
                }
            };
            if resp.status() != http::StatusCode::PARTIAL_CONTENT {
                let status = resp.status();
                let _ = dead
                    .send(Msg::Dead(id, format!("期望 206, 实得 {status}")))
                    .await;
                return;
            }
            let mut body = resp.into_body();
            'stream: loop {
                tokio::select! {
                    frame = body.frame() => {
                        match frame {
                            Some(Ok(f)) => {
                                let Some(d) = f.data_ref() else { continue };
                                if d.is_empty() { continue; }
                                let end_now = end_a.load(Ordering::Relaxed);
                                let room = end_now.saturating_sub(pos);
                                if room == 0 {
                                    continue 'span; // 段被切到头，完成。
                                }
                                let n = (d.len() as u64).min(room) as usize;
                                if let Err(e) = file.write_all(&d[..n]) {
                                    let _ = dead.send(Msg::Dead(id, format!("写盘失败 {e}"))).await;
                                    return;
                                }
                                pos += n as u64;
                                got += n as u64;
                                last_byte = Instant::now();
                                failures = 0;
                                sent.fetch_add(n as u64, Ordering::Relaxed);
                                // 切尾竞态修正：end 刚被下调越过本次已写位置 →
                                // 截掉多写的帧尾，pos 收回到新 end（尾巴另有人写）。
                                let e2 = end_a.load(Ordering::Relaxed);
                                if pos > e2 {
                                    got -= pos - e2; // 截掉的部分不计本段进度
                                    let keep = e2.saturating_sub(span.start);
                                    if file.set_len(keep).is_ok() {
                                        let _ = file.seek(SeekFrom::Start(keep));
                                    }
                                    pos = e2;
                                }
                                pos_a.store(pos, Ordering::Relaxed);
                                span_got_a.store(got, Ordering::Relaxed);
                                if pos >= e2 {
                                    continue 'span; // 段完成。
                                }
                                // n < 帧长：尾巴刚被切走，多余帧字节丢弃，下帧 room==0。
                            }
                            Some(Err(e)) => {
                                conn = None;
                                failures += 1;
                                if failures > MAX_FAILURES {
                                    let _ = dead.send(Msg::Dead(id, format!("流中断: {e}"))).await;
                                    return;
                                }
                                break 'stream; // 重请求。
                            }
                            None => {
                                conn = None;
                                failures += 1;
                                if failures > MAX_FAILURES {
                                    let _ = dead
                                        .send(Msg::Dead(id, "服务器提前关流".to_string()))
                                        .await;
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
                                let _ = dead
                                    .send(Msg::Dead(id, "本段超时零字节, 判僵尸".to_string()))
                                    .await;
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
