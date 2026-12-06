//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! ① 探路：16KB 并发，首字节赢，其余掐断；
//! ② 按来源数切一次，每来源一条通道起跑（片边界固定，断点续传不能跨边界）；
//! ③ 每 1.5 秒一轮：扫盘算区间速度 → 全通道 ect 体检（慢于最小 ect+1s 的切掉）
//!    → 切掉的片重回待派 → 四种切法试算总 ect 选定 → 按 ect 派片；
//! ④ 全部落盘后按起点合并、校验。
//! 每片流式落盘 `.cache/tmp/{起点}.part`，断点即文件长度。

pub(crate) mod cache;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod registry;
pub(crate) mod schedule;

use crate::robot::h1_channel;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use schedule::{Chunk, Snap};
use serde::Serialize;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 巡检周期。
const TICK: Duration = Duration::from_millis(500);
/// 派片后这么多秒内不记速（爬坡期），之后才开始算窗口速度。
const SPEED_WARMUP_SECS: u64 = 1;
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 分片数：剩余字节固定切成这么多片。
const PIECES: u64 = 24;
/// 慢通道切除阈值：ect 大于最小 ect 这么多秒才切（500ms 采样波动大，留点余量）。
const CUT_MARGIN_SECS: f64 = 2.0;
/// 只剩一条在跑时，它的 ect 超过这么多秒且有 idle 能接管，就切掉重派。
const TAKE_OVER_SECS: f64 = 30.0;
/// 长时间（这么多轮 × 0.5s）一个字节都没进展就判失败，防死循环。
const NO_PROGRESS_ROUNDS: u32 = 120;
/// 连续多少轮全场零速才强制切（0.5s × 6 = 3 秒）。
const NO_SPEED_ROUNDS: u32 = 6;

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
    /// 总速度（字节/秒，各在跑通道区间速度之和）。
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
    /// 当前活通道数。
    active: u32,
    /// 失败次数（多了就少用）。
    #[allow(dead_code)]
    fail_count: u32,
}

/// 一条通道的运行时状态。
struct Chan {
    /// 所属来源下标（sources 里的位置）。
    src: usize,
    label: String,
    /// 这条通道被切/失败过几次。
    fail_count: u32,
    /// 累计已传字节（worker 实时累加，主循环读）。
    sent: Arc<AtomicU64>,
    /// 派片时的 sent 快照（算本片已传）。
    chunk_base_sent: u64,
    /// 实时速度（字节/秒），由该通道自己的下载线程计时写入。
    speed: Arc<AtomicU64>,
    busy: bool,
    running: Option<Chunk>,
    /// 本片派发时刻（爬坡期 1 秒内不记速）。
    dispatched_at: Option<Instant>,
    dead: bool,
    tx: Option<mpsc::Sender<Chunk>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Chan {
    fn snap(&self) -> Snap {
        let sent_now = self.sent.load(Ordering::Relaxed);
        let in_chunk = sent_now.saturating_sub(self.chunk_base_sent);
        let remain = self
            .running
            .map(|c| c.len().saturating_sub(in_chunk))
            .unwrap_or(0);
        Snap {
            speed: (self.speed.load(Ordering::Relaxed) as f64).max(1.0),
            busy: self.busy,
            remain,
        }
    }
}

/// 通道任务与主控之间的消息。
enum Msg {
    /// 某通道跑完一片：(通道号, 是否成功, 失败原因)。
    ChunkDone(u32, bool, Option<String>),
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
        (log)(&format!("[下载器] 直连跟跳: {} -> {}", host_of(url), host_of(&direct_url)));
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

    // ③ 片边界：剩余（总大小 − 8KB 首片）平均切 24 片，之后固定。
    let remaining = total.saturating_sub(probe::PROBE_LEN);
    let chunk_sz = remaining.div_ceil(PIECES).max(1);
    let mut pending: VecDeque<Chunk> = VecDeque::new();
    for i in 0..PIECES {
        let start = probe::PROBE_LEN + i * chunk_sz;
        if start >= total {
            break;
        }
        pending.push_back(Chunk {
            start,
            end: (start + chunk_sz).min(total),
        });
    }
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 剩余 {remaining}B 切 {PIECES} 片 {chunk_sz}B/片",
        head.len()
    ));

    // ④ 构建来源池 + 每来源起一条通道。
    let (tx, mut rx) = mpsc::channel::<Msg>(64);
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
            active: 0,
            fail_count: 0,
        })
        .collect();
    let mut chans: Vec<Chan> = Vec::new();
    for i in 0..sources.len() {
        spawn_chan(&mut chans, &mut sources, i, &tx, log);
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

    // 起跑：每个空闲通道派一片。
    dispatch(&mut chans, &mut sources, &mut pending, &tx, log);

    // ⑤ 主循环。
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut revive_attempts = 0u32;
    // 连续"全场零速"的轮数：数据还没到就跳过决策，连续 3 轮才强制切。
    let mut no_speed_rounds = 0u32;
    // 每个片被重派的次数（防同一片来回震荡永远下不完）。
    let mut retried: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    // 长时间零进展兜底：防止所有通道都卡死时无限空转。
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(Msg::ChunkDone(id, ok, err)) => {
                        let c = &mut chans[id as usize];
                        c.busy = false;
                        c.running = None;
                        c.dispatched_at = None;
                        if !ok {
                            if let Some(e) = err {
                                (log)(&format!("[下载器] {} 通道退出: {e}", c.label));
                            }
                            c.dead = true;
                            c.tx = None;
                        }
                        // 通道刚空出来：立刻抢最慢通道的片，别白等 1.5 秒。
                        if pending.is_empty() {
                            steal_one(&mut chans, &mut sources, &mut pending, &tx, &mut retried, log);
                            dispatch(&mut chans, &mut sources, &mut pending, &tx, log);
                        }
                    }
                    None => break,
                }
            }
            _ = ticker.tick() => {
                // 扫盘：更新进度 + 采样区间速度。
                let done = scan_done();
                // 速度由各通道下载线程自己计时维护，这里不再集中采样。
                // 每通道已传字节，供 UI 显示各自进度。
                let per: Vec<(u64, bool)> = chans
                    .iter()
                    .map(|c| (c.sent.load(Ordering::Relaxed), !c.dead))
                    .collect();
                let total_speed: f64 = chans.iter().map(|c| c.speed.load(Ordering::Relaxed) as f64).sum();
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    s.speed = total_speed as u64;
                    for (i, ci) in s.channels.iter_mut().enumerate() {
                        if let Some(&(d, alive)) = per.get(i) {
                            ci.done = d;
                            ci.alive = alive;
                        }
                    }
                });
                // 完成：落盘总长 == 总大小即算下完（不管是否有通道还挂着 busy）。
                if done >= total {
                    break;
                }
                // 长时间零进展：全卡死就判失败，不无限空转。
                if done > last_done {
                    last_done = done;
                    no_progress_rounds = 0;
                } else {
                    no_progress_rounds += 1;
                    if no_progress_rounds >= NO_PROGRESS_ROUNDS {
                        return Err(format!(
                            "长时间无进展（{} 轮约 {} 秒落盘停在 {}B）",
                            no_progress_rounds,
                            no_progress_rounds * 3 / 2,
                            done
                        ));
                    }
                }
                // 剩余字节 = 待派 + 在跑未下部分。
                let remaining_bytes = remaining_total(&chans, &pending);
                if remaining_bytes > 0 {
                    let snaps: Vec<Snap> =
                        chans.iter().filter(|c| !c.dead).map(|c| c.snap()).collect();
                    let gect = schedule::global_ect(&snaps, remaining_bytes);
                    (log)(&format!(
                        "[下载器] 全局 ect {gect:.1}s, 剩余 {remaining_bytes}B, 待派 {} 片, 活通道 {}",
                        pending.len(),
                        snaps.len()
                    ));
                }
                // 数据驱动：有速度样本才判；全场零速（数据没到）先跳过，连续 3 轮才强制切。
                let any_speed = chans
                    .iter()
                    .any(|c| !c.dead && c.busy && c.speed.load(Ordering::Relaxed) > 0);
                if any_speed {
                    no_speed_rounds = 0;
                    // ① ect 体检：切掉慢于最小 ect + 1s 的在跑通道。
                    cut_slow(&mut chans, &mut sources, &mut pending, &mut retried, log);
                } else {
                    no_speed_rounds += 1;
                    if no_speed_rounds >= NO_SPEED_ROUNDS {
                        // 连续 3 轮一个字节都没采到：真全卡了，强制切掉除进度最多之外的重来。
                        force_cut(&mut chans, &mut sources, &mut pending, &mut retried, log);
                        no_speed_rounds = 0;
                    }
                }
                // ③ 派片。
                dispatch(&mut chans, &mut sources, &mut pending, &tx, log);
                // 全灭检测：还有片没派完但一条活通道都没有 → 计次，超限失败（防死循环）。
                if !pending.is_empty()
                    && !chans.iter().any(|c| !c.dead && c.tx.is_some())
                {
                    revive_attempts += 1;
                    if revive_attempts > 30 {
                        return Err("所有通道都建不起来，下载失败".to_string());
                    }
                } else {
                    revive_attempts = 0;
                }
            }
        }
    }

    // ⑥ 收尾。
    for c in chans.iter_mut() {
        if let Some(h) = c.handle.take() {
            h.abort();
        }
    }
    let written = cache::merge(&full_path)?;
    if written != total {
        return Err(format!("合并大小 {written} != 总大小 {total}"));
    }
    (log)(&format!(
        "[下载器] 完成: {} ({written}B)",
        full_path.display()
    ));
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

/// 扫缓存目录，返回所有 .part 长度之和。
fn scan_done() -> u64 {
    cache::existing_parts().iter().map(|(_, l)| *l).sum()
}

/// 剩余字节 = 待派片 + 在跑通道未下完的部分。
fn remaining_total(chans: &[Chan], pending: &VecDeque<Chunk>) -> u64 {
    let p: u64 = pending.iter().map(|c| c.len()).sum();
    let r: u64 = chans
        .iter()
        .filter(|c| !c.dead)
        .map(|c| {
            c.running
                .map(|ch| {
                    let in_chunk = c.sent.load(Ordering::Relaxed).saturating_sub(c.chunk_base_sent);
                    ch.len().saturating_sub(in_chunk)
                })
                .unwrap_or(0)
        })
        .sum();
    p + r
}

/// 新建一条通道：挂在指定来源下，用该来源的记忆 IP。
fn spawn_chan(
    chans: &mut Vec<Chan>,
    sources: &mut Vec<Source>,
    src: usize,
    tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) {
    let (label, dial_host, url, ip) = {
        let s = &sources[src];
        (s.label.clone(), s.dial_host.clone(), s.url.clone(), s.ip.clone())
    };
    let (ctx, crx) = mpsc::channel::<Chunk>(8);
    let sent = Arc::new(AtomicU64::new(0));
    let sent2 = sent.clone();
    let speed = Arc::new(AtomicU64::new(0));
    let speed2 = speed.clone();
    let id = chans.len() as u32;
    let log2 = log.clone();
    let tx2 = tx.clone();
    let handle = tokio::spawn(async move {
        worker(id, dial_host, url, ip, crx, tx2, sent2, speed2, log2).await;
    });
    chans.push(Chan {
        src,
        label: label.clone(),
        fail_count: 0,
        sent,
        chunk_base_sent: 0,
        busy: false,
        running: None,
        dispatched_at: None,
        dead: false,
        speed,
        tx: Some(ctx),
        handle: Some(handle),
    });
    sources[src].active += 1;
    let ip_for_log = sources[src].ip.clone();
    (log)(&format!("[下载器] 新建通道 {label} (ip {ip_for_log})"));
}

/// 某来源的预计速度：优先该来源现有活通道均速，没有才用全局均速，再没有给 1。
fn source_speed(chans: &[Chan], src: usize) -> f64 {
    let same: Vec<f64> = chans
        .iter()
        .filter(|c| c.src == src && !c.dead)
        .map(|c| c.speed.load(Ordering::Relaxed) as f64)
        .filter(|s| *s > 0.0)
        .collect();
    if !same.is_empty() {
        return same.iter().sum::<f64>() / same.len() as f64;
    }
    let all: Vec<f64> = chans
        .iter()
        .filter(|c| !c.dead)
        .map(|c| c.speed.load(Ordering::Relaxed) as f64)
        .filter(|s| *s > 0.0)
        .collect();
    if all.is_empty() {
        1.0
    } else {
        all.iter().sum::<f64>() / all.len() as f64
    }
}

/// 抢活：有空闲通道、待派队列空时，把全场 ect 最大的在跑通道的片抢过来续传，
/// 比一比划算才抢（省掉它干等 1.5 秒）。
fn steal_one(
    chans: &mut Vec<Chan>,
    sources: &mut Vec<Source>,
    pending: &mut VecDeque<Chunk>,
    tx: &mpsc::Sender<Msg>,
    retried: &mut std::collections::HashMap<u64, u32>,
    log: &LogFn,
) {
    let Some(idle_i) = (0..chans.len())
        .find(|&i| !chans[i].busy && !chans[i].dead && chans[i].tx.is_some())
    else {
        return;
    };
    let Some(slow_i) = (0..chans.len())
        .filter(|&i| chans[i].busy && !chans[i].dead)
        .max_by(|&a, &b| {
            schedule::current_ect(&chans[a].snap())
                .partial_cmp(&schedule::current_ect(&chans[b].snap()))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    else {
        return;
    };
    if slow_i == idle_i {
        return;
    }
    let Some(piece) = chans[slow_i].running else {
        return;
    };
    if *retried.get(&piece.start).unwrap_or(&0) >= 20 {
        return;
    }
    let slow_ect = schedule::current_ect(&chans[slow_i].snap());
    let take_ect = schedule::ect_after(&chans[idle_i].snap(), piece.len());
    if take_ect >= slow_ect {
        return;
    }
    let src = chans[slow_i].src;
    let c = &mut chans[slow_i];
    if let Some(ch) = c.running.take() {
        *retried.entry(ch.start).or_insert(0) += 1;
        pending.push_back(ch);
    }
    if let Some(h) = c.handle.take() {
        h.abort();
    }
    c.tx = None;
    c.fail_count += 1;
    sources[src].active = sources[src].active.saturating_sub(1);
    c.dead = true;
    c.busy = false;
    (log)(&format!(
        "[下载器] 抢活: 空闲通道接管慢通道片, 原 ect {slow_ect:.1}s → 接手 {take_ect:.1}s"
    ));
    let _ = tx;
}

/// ect 体检：在跑的通道按「剩余未下 / 速度」算 ect，大于最小 ect + 1s 的全切掉，
/// 片回待派（断点续传），由派发立即新建通道顶上。
fn cut_slow(
    chans: &mut Vec<Chan>,
    sources: &mut Vec<Source>,
    pending: &mut VecDeque<Chunk>,
    retried: &mut std::collections::HashMap<u64, u32>,
    log: &LogFn,
) {
    let busy: Vec<usize> = (0..chans.len())
        .filter(|&i| {
            chans[i].busy
                && !chans[i].dead
                && chans[i]
                    .dispatched_at
                    .map(|t| t.elapsed() >= Duration::from_secs(SPEED_WARMUP_SECS))
                    .unwrap_or(false)
        })
        .collect();
    if busy.is_empty() {
        return;
    }
    let idle_exists = chans.iter().any(|c| !c.busy && !c.dead && c.tx.is_some());
    let ects: Vec<f64> = busy
        .iter()
        .map(|&i| schedule::current_ect(&chans[i].snap()))
        .collect();
    let min_ect = ects.iter().cloned().fold(f64::MAX, f64::min);
    let keep = ects
        .iter()
        .enumerate()
        .min_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(i, _)| busy[i])
        .unwrap();
    let mut cut = 0usize;
    for (k, &i) in busy.iter().enumerate() {
        let should = if i == keep {
            busy.len() == 1 && idle_exists && ects[k] > TAKE_OVER_SECS
        } else {
            ects[k] > min_ect + CUT_MARGIN_SECS
        };
        if !should {
            continue;
        }
        let src = chans[i].src;
        let c = &mut chans[i];
        if let Some(ch) = c.running.take() {
            if *retried.get(&ch.start).unwrap_or(&0) >= 20 {
                c.running = Some(ch);
                continue;
            }
            *retried.entry(ch.start).or_insert(0) += 1;
            pending.push_back(ch);
        }
        if let Some(h) = c.handle.take() {
            h.abort();
        }
        c.tx = None;
        c.fail_count += 1;
        sources[src].active = sources[src].active.saturating_sub(1);
        c.dead = true;
        c.busy = false;
        cut += 1;
    }
    if cut > 0 {
        (log)(&format!(
            "[下载器] ect 体检: 切 {cut} 条慢通道, 最小 ect {min_ect:.1}s, 待派 {} 片",
            pending.len()
        ));
    }
}

/// 兜底强切：连续多轮全场零速（真全卡了），留进度最多的一条，其余切掉重来。
fn force_cut(
    chans: &mut Vec<Chan>,
    sources: &mut Vec<Source>,
    pending: &mut VecDeque<Chunk>,
    retried: &mut std::collections::HashMap<u64, u32>,
    log: &LogFn,
) {
    let busy: Vec<usize> = (0..chans.len())
        .filter(|&i| chans[i].busy && !chans[i].dead)
        .collect();
    let idle_exists = chans.iter().any(|c| !c.busy && !c.dead && c.tx.is_some());
    // 只有 1 条在跑且没有 idle 能接手时不切（切了没人补）；有 idle 就允许切。
    if busy.len() <= 1 && !idle_exists {
        return;
    }
    // 只有 1 条在跑但有 idle 能接手：不设 keep，直接切掉让它重派。
    let keep = if busy.len() == 1 && idle_exists {
        None
    } else {
        Some(
            *busy
                .iter()
                .max_by_key(|&&i| chans[i].sent.load(Ordering::Relaxed))
                .unwrap(),
        )
    };
    let mut cut = 0usize;
    for &i in &busy {
        if keep == Some(i) {
            continue;
        }
        let c = &mut chans[i];
        if let Some(ch) = c.running.take() {
            // 同一片重派太多次就别再切了，让它慢慢跑完（防无限切同一片）。
            if *retried.get(&ch.start).unwrap_or(&0) >= 20 {
                c.running = Some(ch);
                continue;
            }
            *retried.entry(ch.start).or_insert(0) += 1;
            pending.push_back(ch);
        }
        if let Some(h) = c.handle.take() {
            h.abort();
        }
        c.tx = None;
        c.fail_count += 1;
        sources[c.src].active = sources[c.src].active.saturating_sub(1);
        c.dead = true;
        c.busy = false;
        cut += 1;
    }
    (log)(&format!("[下载器] 连续多轮零速, 强制切 {cut} 条, 待派 {} 片", pending.len()));
}

/// 派片：对一片，把所有候选放在一起比 ect——空闲通道（片/它速度）和未建通道
/// （片/同源均速 + 爬坡 + 建连），谁最小就给谁；未建赢了就建一条派给它。
fn dispatch(
    chans: &mut Vec<Chan>,
    sources: &mut Vec<Source>,
    pending: &mut VecDeque<Chunk>,
    tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) {
    loop {
        let Some(chunk) = pending.pop_front() else {
            break;
        };
        // 候选1：空闲通道。
        let mut best_chan: Option<(usize, f64)> = None;
        for (i, c) in chans.iter().enumerate() {
            if c.busy || c.dead || c.tx.is_none() {
                continue;
            }
            let v = schedule::ect_after(&c.snap(), chunk.len());
            if best_chan.map(|(_, bv)| v < bv).unwrap_or(true) {
                best_chan = Some((i, v));
            }
        }
        // 候选2：未建通道（每来源一条，名额内）。
        let mut best_new: Option<(usize, f64)> = None;
        for (si, src) in sources.iter().enumerate() {
            let speed = source_speed(chans, si);
            let ect = chunk.len() as f64 / speed.max(1.0)
                + (src.ramp_ms + src.dial_ms) as f64 / 1000.0;
            if best_new.map(|(_, bv)| ect < bv).unwrap_or(true) {
                best_new = Some((si, ect));
            }
        }
        // 谁最小。
        let i = match (best_chan, best_new) {
            (Some((ci, cv)), Some((si, nv))) => {
                if cv <= nv {
                    ci
                } else {
                    let before = chans.len();
                    spawn_chan(chans, sources, si, tx, log);
                    before // spawn 后新通道就在这个下标
                }
            }
            (Some((ci, _)), None) => ci,
            (None, Some((si, _))) => {
                let before = chans.len();
                spawn_chan(chans, sources, si, tx, log);
                before
            }
            (None, None) => {
                pending.push_front(chunk);
                break;
            }
        };
        let c = &mut chans[i];
        let sent_ok = match &c.tx {
            Some(tx) => tx.try_send(chunk).is_ok(),
            None => false,
        };
        if sent_ok {
            c.busy = true;
            c.chunk_base_sent = c.sent.load(Ordering::Relaxed);
            c.running = Some(chunk);
            c.dispatched_at = Some(Instant::now());
        } else {
            pending.push_front(chunk);
            break;
        }
    }
}

/// 通道任务：常驻，循环领片 → 下载写盘 → 回报。
async fn worker(
    id: u32,
    dial_host: String,
    url: String,
    ip: String,
    mut rx: mpsc::Receiver<Chunk>,
    tx: mpsc::Sender<Msg>,
    sent: Arc<AtomicU64>,
    speed: Arc<AtomicU64>,
    log: LogFn,
) {
    let opened = if h1_channel::candidate_ips(&dial_host).is_some() {
        h1_channel::open_at(&ip, &log).await
    } else {
        h1_channel::open_by_name(&dial_host, &log).await
    };
    let mut ch = match opened {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(Msg::ChunkDone(id, false, Some(e))).await;
            return;
        }
    };
    while let Some(chunk) = rx.recv().await {
        match download_chunk(&mut ch, &url, &dial_host, chunk, &sent, &speed, &log).await {
            Ok(()) => {
                let _ = tx.send(Msg::ChunkDone(id, true, None)).await;
            }
            Err(e) => {
                let _ = tx.send(Msg::ChunkDone(id, false, Some(e))).await;
                return;
            }
        }
    }
}

/// 下载一片：断点续传 + 流式写 .part + 校验下满。
async fn download_chunk(
    ch: &mut h1_channel::H1Channel,
    url: &str,
    dial_host: &str,
    chunk: Chunk,
    sent: &AtomicU64,
    speed: &AtomicU64,
    log: &LogFn,
) -> Result<(), String> {
    let (mut file, have) = cache::open_part_append(chunk.start)?;
    let from = chunk.start + have;
    if from >= chunk.end {
        return Ok(());
    }
    let uri: http::Uri = url.parse().map_err(|e| format!("URL 解析失败: {e}"))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let req = hyper::Request::builder()
        .method(http::Method::GET)
        .uri(pq)
        .header(http::header::HOST, dial_host)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(
            http::header::RANGE,
            format!("bytes={from}-{}", chunk.end - 1),
        )
        .body(crate::server::protocol::empty_body())
        .map_err(|e| format!("请求构造失败: {e}"))?;
    let resp = ch.send(req, HEAD_BUDGET).await?;
    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
        return Err(format!("期望 206, 实得 {}", resp.status()));
    }
    let need = chunk.end - from;
    let mut body = resp.into_body();
    let mut written = 0u64;
    // 本通道自己计时：前 1 秒爬坡不记速，之后每 500ms 刷新一次自己的速度。
    let t0 = Instant::now();
    let mut win_start = Instant::now();
    let mut win_bytes = 0u64;
    while let Some(frame) = body.frame().await {
        let Ok(f) = frame else { break };
        if let Some(d) = f.data_ref() {
            if d.is_empty() {
                continue;
            }
            file.write_all(d).map_err(|e| format!("写盘失败 {e}"))?;
            written += d.len() as u64;
            sent.fetch_add(d.len() as u64, Ordering::Relaxed);
            win_bytes += d.len() as u64;
            let el = win_start.elapsed();
            if t0.elapsed() >= Duration::from_secs(SPEED_WARMUP_SECS)
                && el >= Duration::from_millis(500)
            {
                let bps = (win_bytes as f64 * 1000.0 / el.as_millis().max(1) as f64) as u64;
                speed.store(bps, Ordering::Relaxed);
                win_start = Instant::now();
                win_bytes = 0;
            }
            // 读满片长就停：别等服务器关流（keep-alive 不关会让 worker 卡 busy）。
            if written >= need {
                break;
            }
        }
    }
    // 收尾：用整片平均速度（最后一块窗口太短会算出虚高值）。
    let total_el = t0.elapsed().as_millis().max(1) as u64;
    if t0.elapsed() >= Duration::from_secs(SPEED_WARMUP_SECS) {
        speed.store(written.saturating_mul(1000) / total_el, Ordering::Relaxed);
    }
    let _ = file.flush();
    if written < need {
        return Err(format!(
            "片 [{},{}) 只下 {written}/{need}B",
            chunk.start, chunk.end
        ));
    }
    (log)(&format!(
        "[下载器] {dial_host} 片 [{},{}) 完成 {written}B",
        chunk.start, chunk.end
    ));
    Ok(())
}
