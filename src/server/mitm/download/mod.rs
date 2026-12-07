//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! ① 探路：8KB 并发，首字节赢，其余掐断；建连成功的来源（镜像+直连）全部留用。
//! ② 段模型调度（schedule::Planner，IDM 式）：开局一整段；空闲通道领活——无主段、
//!    接管还没收到首字节的邻段、或把最大段对半分；worker 写盘前先认领，
//!    切点永远落在认领边界上，绝不切进正在写的字节。
//! ③ 主循环 500ms 一轮：UI 进度 → 卡死/僵尸清除/水位再平衡（超理想份额 1.3 倍切尾巴，
//!    不杀通道）→ 没空闲通道且还有活可分时，按 ect 在来源之间加派新通道。
//! ④ 全部落盘后按起点合并、校验。
//! 每段流式落盘 `.cache/tmp/{起点}.part`，断点即段起点 + 盘上长度。

pub(crate) mod cache;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod schedule;

use crate::robot::h1_channel::{self, H1Channel};
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use schedule::{global_ect, Assignment, Claim, Planner};
use serde::Serialize;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 巡检周期。
const TICK: Duration = Duration::from_millis(500);
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 切分后每半的最小长度。
const MIN_SPLIT: u64 = 256 * 1024;
/// 通道总数上限。
const MAX_CHANS: usize = 16;
/// 每这么多字节最多摊一条通道（小文件不多开）。
const INITIAL_PIECE: u64 = 64 * 1024;
/// 水位再平衡滞回：剩余量超过理想份额（R·v_i/Σv）这么多倍才切尾巴，防均衡点抖动。
const REBALANCE_HYSTERESIS: f64 = 1.3;
/// 僵尸判定：握段这么久从没亮过速（滴字/挂死）就杀通道。
const ZOMBIE_SECS: u64 = 10;
/// worker 静默多久就重连（前提是别人还在收数据：链路通，是这条路不通）。
const STALL_RECONNECT: Duration = Duration::from_secs(2);
/// 全场都静默时，等这么久也强制重连（线路抖动自愈）。
const FORCE_RECONNECT: Duration = Duration::from_secs(6);
/// 长时间零进展判失败（120 轮 × 0.5s = 60s），防全场卡死时空转。
const NO_PROGRESS_ROUNDS: u32 = 120;
/// 空闲通道再找活的间隔。
const IDLE_LOOK: Duration = Duration::from_millis(200);
/// 一条通道连续失败（建连/断流/卡死重连）这么多次就报死；有进展即清零。
const MAX_FAILURES: u32 = 5;
/// 失败重试间隔。
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// 来源连续失败这么多次就不再给它加新通道。
const SOURCE_FAIL_CAP: u32 = 3;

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
    /// 总速度（字节/秒，各在跑通道速度之和）。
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
    dial_ms: u64,
    ramp_ms: u64,
    /// 连续失败次数（超过上限不再给它加通道）。
    fail_count: u32,
}

/// 一条通道在主循环侧的状态（运行真相在 Planner 与 worker 的原子计数里）。
struct Chan {
    src: usize,
    label: String,
    /// 累计已传字节（worker 实时累加，UI 用）。
    sent: Arc<AtomicU64>,
    /// 当前段写到哪（切尾巴算剩余用）。
    pos: Arc<AtomicU64>,
    /// 当前段累计速度（字节/秒；UI + 加派估速）。
    speed: Arc<AtomicU64>,
    /// tick 间 pos 增量的 EWMA（主循环侧维护）：对突发限速反应快，供水位填充。
    ewma: f64,
    /// 上次 tick 的 pos 快照（算增量）。
    last_pos: u64,
    dead: bool,
    handle: Option<tokio::task::JoinHandle<()>>,
}

/// 掐掉所有 worker（下载结束/失败时；worker 平时自己退，这里是兜底）。
fn abort_all(chans: &mut [Chan]) {
    for c in chans.iter_mut() {
        if let Some(h) = c.handle.take() {
            h.abort();
        }
    }
}

/// worker 报死消息。
enum Msg {
    /// (通道号, 原因)。
    Dead(u32, String),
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

    // ③ 段模型：开局一整段（首片已在盘上），爬坡宽限取赢家首字节时间的两倍。
    let planner = Arc::new(Mutex::new(Planner::new(total, MIN_SPLIT, head.len() as u64)));
    {
        let mut p = planner.lock().unwrap();
        p.set_preempt_after(Duration::from_millis((win.ramp_ms * 2).max(20)));
        p.set_stall_after(STALL_RECONNECT);
    }
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 剩余 {}B 交段模型切分",
        head.len(),
        total - head.len() as u64
    ));

    // 通道上限：settings downloadThreads（0=自动封顶 16），小文件不多开。
    let by_size = (total / INITIAL_PIECE).max(1) as usize;
    let k = crate::settings::download_threads() as usize;
    let max_chans = if k > 0 {
        by_size.min(k).min(32)
    } else {
        by_size.min(MAX_CHANS)
    };

    // ③½ 起步均分：剩余预切成约 max_chans 等份，每条通道一出生就领自己那份，
    // 不再串行等前一条切出来，也不超量请求。
    {
        let mut p = planner.lock().unwrap();
        p.spread(max_chans as u32);
    }
    (log)(&format!(
        "[下载器] 起步均分: 剩余 {}B 预切 {} 份",
        total - head.len() as u64,
        max_chans
    ));

    // ④ 来源池：每个来源先起一条通道；后续按 ect 在来源之间加派。
    let (dead_tx, mut dead_rx) = mpsc::channel::<Msg>(64);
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
    let initial = sources.len().min(max_chans);
    for i in 0..initial {
        spawn_chan(&mut chans, &sources, i, &planner, &dead_tx, log);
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
    loop {
        tokio::select! {
            msg = dead_rx.recv() => {
                if let Some(Msg::Dead(id, err)) = msg {
                    let src = chans[id as usize].src;
                    let label = chans[id as usize].label.clone();
                    chans[id as usize].dead = true;
                    sources[src].fail_count += 1;
                    (log)(&format!("[下载器] {label} 通道退出: {err}"));
                    planner.lock().unwrap().release(id);
                }
            }
            _ = ticker.tick() => {
                // 进度 + UI（真相在 Planner：游标即已写盘）。
                let (done, complete, per, busy_flags) = {
                    let p = planner.lock().unwrap();
                    let mut per = Vec::with_capacity(chans.len());
                    let mut busy_flags = Vec::with_capacity(chans.len());
                    for (i, c) in chans.iter().enumerate() {
                        per.push((c.sent.load(Ordering::Relaxed), !c.dead));
                        busy_flags.push(!c.dead && p.holds(i as u32));
                    }
                    (p.downloaded(), p.is_complete(), per, busy_flags)
                };
                // 快反应速度：tick 间 pos 增量的 EWMA——突发限速 1~2 秒就反映到
                // 水位填充；账面累计速度衰减太慢，只留给僵尸判定与派发估速。
                let mut total_speed = 0u64;
                for (i, c) in chans.iter_mut().enumerate() {
                    let pos_now = c.pos.load(Ordering::Relaxed);
                    let inst = pos_now.saturating_sub(c.last_pos) as f64 * 2.0; // 500ms→每秒
                    c.last_pos = pos_now;
                    if busy_flags[i] {
                        c.ewma = c.ewma * 0.7 + inst * 0.3;
                        total_speed += c.ewma as u64;
                    } else {
                        c.ewma = 0.0;
                    }
                }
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
                // 完成：每段游标都到终点即算下完。
                if complete {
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
                    "[下载器] {done}/{total}B, {total_speed}B/s, 活通道 {}, 段 {} 个",
                    per.iter().filter(|(_, a)| *a).count(),
                    planner.lock().unwrap().segments().len()
                ));
                // 全局 ect：已亮速通道的合计速度下，剩余字节还要几秒。
                {
                    let p = planner.lock().unwrap();
                    let remaining = total - done;
                    let snaps: Vec<schedule::Snap> = chans
                        .iter()
                        .enumerate()
                        .filter(|(i, c)| !c.dead && p.holds(*i as u32))
                        .filter_map(|(i, _c)| {
                            p.shown_speed_of(i as u32)
                                .map(|v| schedule::Snap { speed: v })
                        })
                        .collect();
                    let gect = global_ect(&snaps, remaining);
                    (log)(&format!(
                        "[下载器] 全局 ect {gect:.1}s, 剩余 {remaining}B, 亮速通道 {}",
                        snaps.len()
                    ));
                }
                // 体检：卡死的切尾巴；超理想份额 1.3 倍的切尾巴。没人杀通道。
                shed_slows(&planner, &chans, log);
                // 僵尸清除：握段超时零速的杀通道。
                reap_zombies(&planner, &mut chans, &mut sources, log);
                // 没空闲通道且还有活可分：按 ect 挑来源加派一条。
                maybe_spawn(&planner, &mut chans, &sources, max_chans, &dead_tx, log);
                // 全灭兜底：还有活但一条活通道都没有，计次重开，超限失败。
                let any_alive = chans.iter().any(|c| !c.dead);
                if !any_alive {
                    revive_attempts += 1;
                    if revive_attempts > 30 {
                        abort_all(&mut chans);
                        return Err("所有通道都建不起来，下载失败".to_string());
                    }
                    maybe_spawn(&planner, &mut chans, &sources, max_chans, &dead_tx, log);
                } else {
                    revive_attempts = 0;
                }
            }
        }
    }

    // ⑥ 收尾：complete 时每段游标都到终点，没有在写的字节，worker 会自行退出，
    // 这里兜底掐一遍再合并。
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

/// 体检：① 静默超线且别人在收的，尾巴切给无主（worker 自己会重连重领）；
/// ② 已亮速的在跑通道按 ect 排，慢于最小 ect + 余量的切尾巴。切下的尾巴由
/// 空闲通道领走，或触发加派新通道。绝不整条杀。
fn shed_slows(planner: &Mutex<Planner>, chans: &[Chan], log: &LogFn) {
    let mut p = planner.lock().unwrap();
    let mut stalls = 0usize;
    for (i, c) in chans.iter().enumerate() {
        if c.dead {
            continue;
        }
        // 剩得太少就不切（worker 自己 2 秒重连就能续上），免得切出一堆碎段。
        let worth = p
            .room(i as u32, c.pos.load(Ordering::Relaxed))
            .is_some_and(|r| r >= MIN_SPLIT);
        if worth && p.stalled_tail(i as u32) && p.shed_tail(i as u32) {
            stalls += 1;
        }
    }
    if stalls > 0 {
        (log)(&format!("[下载器] 卡死体检: {stalls} 条静默超线, 尾巴切回无主"));
    }
    // 水位再平衡吃 EWMA（对突发限速反应快）；ewma=0=还没样本（爬坡中不参战，
    // 滴字僵尸由超时规则清）。
    let mut cands: Vec<(u32, f64, u64)> = Vec::new();
    for (i, c) in chans.iter().enumerate() {
        if c.dead || !p.holds(i as u32) || c.ewma <= 0.0 {
            continue;
        }
        let Some(room) = p.room(i as u32, c.pos.load(Ordering::Relaxed)) else {
            continue;
        };
        if room < MIN_SPLIT {
            continue;
        }
        cands.push((i as u32, c.ewma, room));
    }
    let remaining = p.size().saturating_sub(p.downloaded());
    let cuts = schedule::plan_rebalance(&cands, remaining, REBALANCE_HYSTERESIS);
    if !cuts.is_empty() {
        let mut cut = 0usize;
        for id in &cuts {
            if p.shed_tail(*id) {
                cut += 1;
            }
        }
        if cut > 0 {
            (log)(&format!(
                "[下载器] 水位再平衡: {cut} 条超载切尾巴, 剩余 {remaining}B / {} 条在跑",
                cands.len()
            ));
        }
    }
}

/// 僵尸清除：握段超过 10s 从未亮速（滴字/挂死，静默判据抓不到的）的通道杀掉，
/// 段退回无主，来源 fail_count+1（超过上限不再给它加通道）。
fn reap_zombies(
    planner: &Arc<Mutex<Planner>>,
    chans: &mut [Chan],
    sources: &mut [Source],
    log: &LogFn,
) {
    let zombies: Vec<u32> = {
        let p = planner.lock().unwrap();
        chans
            .iter()
            .enumerate()
            .filter(|(i, c)| !c.dead && p.holds(*i as u32))
            .filter(|(i, _)| {
                p.shown_speed_of(*i as u32).is_none()
                    && p
                        .held_since(*i as u32)
                        .is_some_and(|t| t.elapsed() >= Duration::from_secs(ZOMBIE_SECS))
            })
            .map(|(i, _)| i as u32)
            .collect()
    };
    for id in zombies {
        let c = &mut chans[id as usize];
        if let Some(h) = c.handle.take() {
            h.abort();
        }
        c.dead = true;
        let label = c.label.clone();
        let src = c.src;
        sources[src].fail_count += 1;
        planner.lock().unwrap().release(id);
        (log)(&format!(
            "[下载器] {label} 握段 {ZOMBIE_SECS}s 零速, 判僵尸清除 (来源失败 {})",
            sources[src].fail_count
        ));
    }
}

/// 加派：有空闲活通道就不加（worker 自己会领活）；没空闲、还有活可分、名额没满，
/// 就按「片/来源估速 + 建连爬坡成本」挑最划算的来源开一条。
fn maybe_spawn(
    planner: &Arc<Mutex<Planner>>,
    chans: &mut Vec<Chan>,
    sources: &[Source],
    max_chans: usize,
    dead_tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) {
    let live = chans.iter().filter(|c| !c.dead).count();
    if live >= max_chans {
        return;
    }
    let p = planner.lock().unwrap();
    // 有空闲活通道：活归它领，不加人。
    for (i, c) in chans.iter().enumerate() {
        if !c.dead && !p.holds(i as u32) {
            return;
        }
    }
    let Some(piece) = p.work_for_new() else {
        return;
    };
    let pace = p.pace();
    drop(p);
    let mut best: Option<(usize, f64)> = None;
    for (si, s) in sources.iter().enumerate() {
        if s.fail_count >= SOURCE_FAIL_CAP {
            continue;
        }
        let v = source_speed(chans, si)
            .or(pace)
            .unwrap_or(1.0);
        let ect = piece as f64 / v.max(1.0) + (s.dial_ms + s.ramp_ms) as f64 / 1000.0;
        if best.map(|(_, b)| ect < b).unwrap_or(true) {
            best = Some((si, ect));
        }
    }
    let Some((si, _)) = best else {
        return;
    };
    spawn_chan(chans, sources, si, planner, dead_tx, log);
}

/// 某来源现有活通道的均速（没报过速的通道不计）；没有则 None（调用方回退全场 pace）。
fn source_speed(chans: &[Chan], src: usize) -> Option<f64> {
    let v: Vec<f64> = chans
        .iter()
        .filter(|c| c.src == src && !c.dead)
        .map(|c| c.speed.load(Ordering::Relaxed) as f64)
        .filter(|s| *s > 0.0)
        .collect();
    (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
}

/// 新建一条通道：挂在指定来源下，用该来源的记忆 IP。
fn spawn_chan(
    chans: &mut Vec<Chan>,
    sources: &[Source],
    src: usize,
    planner: &Arc<Mutex<Planner>>,
    dead_tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) -> u32 {
    let s = &sources[src];
    let id = chans.len() as u32;
    let sent = Arc::new(AtomicU64::new(0));
    let pos = Arc::new(AtomicU64::new(0));
    let speed = Arc::new(AtomicU64::new(0));
    let io = ChanIo {
        planner: planner.clone(),
        dead: dead_tx.clone(),
        sent: sent.clone(),
        pos: pos.clone(),
        speed: speed.clone(),
        log: log.clone(),
    };
    let handle = tokio::spawn(worker(
        id,
        s.dial_host.clone(),
        s.url.clone(),
        s.ip.clone(),
        io,
    ));
    chans.push(Chan {
        src,
        label: s.label.clone(),
        sent,
        pos,
        speed,
        ewma: 0.0,
        last_pos: 0,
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

/// worker 依赖的一束共享句柄（调度器、报死通道、计数原子、日志）。
struct ChanIo {
    planner: Arc<Mutex<Planner>>,
    dead: mpsc::Sender<Msg>,
    sent: Arc<AtomicU64>,
    pos: Arc<AtomicU64>,
    speed: Arc<AtomicU64>,
    log: LogFn,
}

/// 一条常驻通道：领活 → 下载写盘 → 再领活，直到全下完。
/// 连接坏了重开（不换任务）；静默超线重连（不换段）；被抢占/被切尾就从新边界接着干。
async fn worker(id: u32, dial_host: String, url: String, ip: String, io: ChanIo) {
    let ChanIo {
        planner,
        dead,
        sent,
        pos: pos_a,
        speed: speed_a,
        log,
    } = io;
    let mut conn: Option<H1Channel> = None;
    let mut after: Option<u64> = None;
    let mut failures = 0u32;
    loop {
        // 领活（锁不跨 await：先算 assign，没活再开锁看是否完工）。
        let assigned = planner.lock().unwrap().assign(id, after.take());
        let a: Assignment = match assigned {
            Some(a) => a,
            None => {
                if planner.lock().unwrap().is_complete() {
                    return;
                }
                tokio::time::sleep(IDLE_LOOK).await;
                continue;
            }
        };
        // 盘上长度对齐：段起点 + 已写量。缓存比进度长（写盘中断残留）就截掉；短了是盘出问题，报死。
        let seg_start = a.from - a.written;
        let (mut file, _) = match cache::open_part_checked(seg_start, a.written) {
            Ok(v) => v,
            Err(e) => {
                planner.lock().unwrap().release(id);
                let _ = dead.send(Msg::Dead(id, e)).await;
                return;
            }
        };
        // 连接：坏了才重开，好的复用。
        if conn.is_none() {
            match open_chan(&dial_host, &ip, &log).await {
                Ok(c) => conn = Some(c),
                Err(e) => {
                    planner.lock().unwrap().release(id);
                    failures += 1;
                    if failures > MAX_FAILURES {
                        let _ = dead.send(Msg::Dead(id, format!("建连失败: {e}"))).await;
                        return;
                    }
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
            }
        }
        let ch = conn.as_mut().unwrap();
        let Ok(req) = range_req(&dial_host, &url, a.from, a.to) else {
            planner.lock().unwrap().release(id);
            let _ = dead.send(Msg::Dead(id, "请求构造失败".to_string())).await;
            return;
        };
        let resp = match ch.send(req, HEAD_BUDGET).await {
            Ok(r) => r,
            Err(e) => {
                planner.lock().unwrap().release(id);
                conn = None;
                failures += 1;
                if failures > MAX_FAILURES {
                    let _ = dead.send(Msg::Dead(id, format!("请求失败: {e}"))).await;
                    return;
                }
                continue;
            }
        };
        if resp.status() != http::StatusCode::PARTIAL_CONTENT {
            // 这个来源不支持 Range，没法分段下载：退段报死。
            let status = resp.status();
            planner.lock().unwrap().release(id);
            let _ = dead
                .send(Msg::Dead(id, format!("期望 206, 实得 {status}")))
                .await;
            return;
        }
        let mut body = resp.into_body();
        let mut pos = a.from;
        let t0 = Instant::now();
        let mut got = 0u64;
        let mut last_byte = Instant::now();
        loop {
            tokio::select! {
                frame = body.frame() => {
                    match frame {
                        Some(Ok(f)) => {
                            let Some(d) = f.data_ref() else { continue };
                            if d.is_empty() { continue; }
                            let grant = planner.lock().unwrap().claim(id, pos, d.len() as u64);
                            match grant {
                                Claim::Granted(0) => {
                                    // 段到头/被切到头：提交收尾再领。
                                    after = planner.lock().unwrap().commit(id, pos);
                                    break;
                                }
                                Claim::Granted(n) => {
                                    let n = n as usize;
                                    if let Err(e) = file.write_all(&d[..n]) {
                                        planner.lock().unwrap().release(id);
                                        let _ = dead.send(Msg::Dead(id, format!("写盘失败 {e}"))).await;
                                        return;
                                    }
                                    got += n as u64;
                                    pos += n as u64;
                                    last_byte = Instant::now();
                                    failures = 0;
                                    sent.fetch_add(n as u64, Ordering::Relaxed);
                                    pos_a.store(pos, Ordering::Relaxed);
                                    // 累计速度：本段从首字节到现在，满 64KB 且 250ms 才报数。
                                    let el = t0.elapsed();
                                    if got >= schedule::SHOWN_BYTES && el >= schedule::SHOWN_TIME {
                                        let bps = got as f64 / el.as_secs_f64();
                                        speed_a.store(bps as u64, Ordering::Relaxed);
                                    }
                                    if let Some(end) = planner.lock().unwrap().commit(id, pos) {
                                        after = Some(end);
                                        break;
                                    }
                                }
                                Claim::Lost => {
                                    // 被抢占：重新领活。
                                    break;
                                }
                            }
                        }
                        Some(Err(e)) => {
                            // 流断了（没到段尾）：退段重领，连接作废。
                            planner.lock().unwrap().release(id);
                            conn = None;
                            failures += 1;
                            if failures > MAX_FAILURES {
                                let _ = dead.send(Msg::Dead(id, format!("流中断: {e}"))).await;
                                return;
                            }
                            break;
                        }
                        None => {
                            // 服务器提前关流：同样退段重领。
                            planner.lock().unwrap().release(id);
                            conn = None;
                            failures += 1;
                            if failures > MAX_FAILURES {
                                let _ = dead
                                    .send(Msg::Dead(id, "服务器提前关流".to_string()))
                                    .await;
                                return;
                            }
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep(STALL_RECONNECT) => {
                    let silent = last_byte.elapsed();
                    let stuck = planner.lock().unwrap().stalled_tail(id);
                    if stuck || silent >= FORCE_RECONNECT {
                        // 这条路不通（或全线抖动）：退段重连重领，从盘上长度续传。
                        planner.lock().unwrap().release(id);
                        conn = None;
                        failures += 1;
                        if failures > MAX_FAILURES {
                            let _ = dead.send(Msg::Dead(id, "静默超线重连失败".to_string())).await;
                            return;
                        }
                        break;
                    }
                    // 全线都静默：不是这条路的错，继续等。
                }
            }
        }
    }
}
