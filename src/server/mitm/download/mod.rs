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
const TICK: Duration = Duration::from_millis(1500);
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 分片数：剩余字节固定切成这么多片。
const PIECES: u64 = 24;
/// 慢通道切除阈值：ect 大于最小 ect 这么多秒就切。
const CUT_MARGIN_SECS: f64 = 1.0;
/// 只剩一条在跑时，它的 ect 超过这么多秒且有 idle 能接管，就切掉重派。
const TAKE_OVER_SECS: f64 = 30.0;
/// 长时间（这么多轮 × 1.5s）一个字节都没进展就判失败，防死循环。
const NO_PROGRESS_ROUNDS: u32 = 40;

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

/// 一条通道的运行时状态。
struct Chan {
    id: u32,
    label: String,
    dial_host: String,
    url: String,
    ip: String,
    /// 这条通道被切/失败过几次（补拨时优先选失败少的来源，避免反复拨回坏来源）。
    fail_count: u32,
    dial_ms: u64,
    ramp_ms: u64,
    /// 累计已传字节（worker 实时累加，主循环读）。
    sent: Arc<AtomicU64>,
    /// 派片时的 sent 快照（算本片已传）。
    chunk_base_sent: u64,
    /// 上轮采样点累计。
    last_sent: u64,
    /// 区间速度（字节/秒）。
    speed: f64,
    busy: bool,
    running: Option<Chunk>,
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
            speed: self.speed.max(1.0),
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

    // ④ 建通道并起跑。
    let (tx, mut rx) = mpsc::channel::<Msg>(64);
    let mut chans: Vec<Chan> = Vec::with_capacity(probes.len());
    for p in probes.iter() {
        let (ctx, crx) = mpsc::channel::<Chunk>(8);
        let dial_host = p.dial_host.clone();
        let url = p.url.clone();
        let ip = p.ip.clone();
        let log2 = log.clone();
        let tx2 = tx.clone();
        let sent = Arc::new(AtomicU64::new(0));
        let sent2 = sent.clone();
        let id = chans.len() as u32;
        let handle = tokio::spawn(async move {
            worker(id, dial_host, url, ip, crx, tx2, sent2, log2).await;
        });
        chans.push(Chan {
            id,
            label: if p.host == "直连" {
                format!("直连 {}", p.ip)
            } else {
                p.host.clone()
            },
            dial_host: p.dial_host.clone(),
            url: p.url.clone(),
            ip: p.ip.clone(),
            fail_count: 0,
            dial_ms: p.dial_ms,
            ramp_ms: p.ramp_ms,
            sent,
            chunk_base_sent: 0,
            last_sent: 0,
            speed: 0.0,
            busy: false,
            running: None,
            dead: false,
            tx: Some(ctx),
            handle: Some(handle),
        });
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
    dispatch(&mut chans, &mut pending, &tx, log);

    // ⑤ 主循环。
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_tick = Instant::now();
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
                        if !ok {
                            if let Some(e) = err {
                                (log)(&format!("[下载器] {} 通道退出: {e}", c.label));
                            }
                            c.dead = true;
                            c.tx = None;
                        }
                        // 通道刚空出来：立刻抢最慢通道的片，别白等 1.5 秒。
                        if pending.is_empty() {
                            steal_one(&mut chans, &mut pending, &tx, &mut retried, log);
                            dispatch(&mut chans, &mut pending, &tx, log);
                        }
                    }
                    None => break,
                }
            }
            _ = ticker.tick() => {
                let dt = last_tick.elapsed().as_secs_f64().max(0.1);
                last_tick = Instant::now();
                // 扫盘：更新进度 + 采样区间速度。
                let done = scan_done();
                for c in chans.iter_mut() {
                    let now = c.sent.load(Ordering::Relaxed);
                    let delta = now.saturating_sub(c.last_sent);
                    c.speed = delta as f64 / dt;
                    c.last_sent = now;
                }
                // 每通道已传字节，供 UI 显示各自进度。
                let per: Vec<(u64, bool)> = chans
                    .iter()
                    .map(|c| (c.sent.load(Ordering::Relaxed), !c.dead))
                    .collect();
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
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
                    .any(|c| !c.dead && c.busy && c.speed > 0.0);
                if any_speed {
                    no_speed_rounds = 0;
                    // ① ect 体检：切掉慢于最小 ect + 1s 的在跑通道。
                    cut_slow(&mut chans, &mut pending, &mut retried, log);
                    // ② 试建最能拉低全局 ect 的新通道（划算才建）。
                    try_build_best(&mut chans, &mut pending, &tx, log);
                } else {
                    no_speed_rounds += 1;
                    if no_speed_rounds >= 3 {
                        // 连续 3 轮一个字节都没采到：真全卡了，强制切掉除进度最多之外的重来。
                        force_cut(&mut chans, &mut pending, &mut retried, log);
                        no_speed_rounds = 0;
                    }
                }
                // ③ 派片。
                dispatch(&mut chans, &mut pending, &tx, log);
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

/// 预计某条通道的速度：优先自己历史速度，其次同来源活通道均速，再次全局均速。
fn est_speed(chans: &[Chan], i: usize) -> f64 {
    if chans[i].speed > 0.0 {
        return chans[i].speed;
    }
    let label = chans[i].label.clone();
    let same: Vec<f64> = chans
        .iter()
        .filter(|c| !c.dead && c.label == label)
        .map(|c| c.speed)
        .filter(|s| *s > 0.0)
        .collect();
    if !same.is_empty() {
        return same.iter().sum::<f64>() / same.len() as f64;
    }
    let all: Vec<f64> = chans
        .iter()
        .filter(|c| !c.dead)
        .map(|c| c.speed)
        .filter(|s| *s > 0.0)
        .collect();
    if all.is_empty() {
        1.0
    } else {
        all.iter().sum::<f64>() / all.len() as f64
    }
}

/// 试建一条新通道：遍历死通道候选，算"建它后全局 ect"，选降得最多且低于当前的建。
fn try_build_best(
    chans: &mut Vec<Chan>,
    pending: &mut VecDeque<Chunk>,
    tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) -> bool {
    let remaining = remaining_total(chans, pending);
    if remaining == 0 {
        return false;
    }
    let alive: Vec<Snap> = chans.iter().filter(|c| !c.dead).map(|c| c.snap()).collect();
    let cur = schedule::global_ect(&alive, remaining);
    let mut best: Option<(usize, f64)> = None;
    for i in (0..chans.len()).filter(|&k| chans[k].dead && chans[k].handle.is_none()) {
        let speed = est_speed(chans, i);
        // 失败过的来源加惩罚，优先试没怎么失败过的来源（同来源 IP 不换，只能换来源）。
        let ect = schedule::global_ect_with_new(
            &alive,
            remaining,
            speed,
            chans[i].dial_ms,
            chans[i].ramp_ms,
        ) + chans[i].fail_count as f64 * 5.0;
        if ect < cur && best.map(|(_, b)| ect < b).unwrap_or(true) {
            best = Some((i, ect));
        }
    }
    match best {
        Some((i, ect)) => {
            (log)(&format!(
                "[下载器] 试建 {} 能让全局 ect {cur:.1}s → {ect:.1}s, 建",
                chans[i].label
            ));
            do_revive(chans, i, tx, log);
            true
        }
        None => false,
    }
}

/// 实际复活某条死通道：用记忆的 ip 重开，通道号不变。
fn do_revive(chans: &mut Vec<Chan>, i: usize, tx: &mpsc::Sender<Msg>, log: &LogFn) {
    let c = &mut chans[i];
    let (ctx, crx) = mpsc::channel::<Chunk>(8);
    let id = c.id;
    let dial_host = c.dial_host.clone();
    let url = c.url.clone();
    // 补拨严格用记忆的 IP，不轮换同来源的其他 IP（要换就换来源）。
    let ip = c.ip.clone();
    let sent = c.sent.clone();
    let tx2 = tx.clone();
    let log2 = log.clone();
    let label = c.label.clone();
    let ip_for_log = ip.clone();
    let handle = tokio::spawn(async move {
        worker(id, dial_host, url, ip, crx, tx2, sent, log2).await;
    });
    c.tx = Some(ctx);
    c.handle = Some(handle);
    c.dead = false;
    c.busy = false;
    c.chunk_base_sent = c.sent.load(Ordering::Relaxed);
    (log)(&format!("[下载器] 补拨通道 {label} (ip {ip_for_log})"));
}

/// ect 体检：在跑的通道按「剩余未下 / 速度」算 ect，切掉大于最小 ect + 1s 的。
/// 只剩 1 条在跑但慢到爆、且有空闲通道能接手时也切（否则最后一个片会死等卡死通道）。
fn cut_slow(
    chans: &mut [Chan],
    pending: &mut VecDeque<Chunk>,
    retried: &mut std::collections::HashMap<u64, u32>,
    log: &LogFn,
) {
    let busy: Vec<usize> = (0..chans.len())
        .filter(|&i| chans[i].busy && !chans[i].dead)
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
            // 唯一在跑一条：慢到爆且有 idle 能接管才切。
            busy.len() == 1 && idle_exists && ects[k] > TAKE_OVER_SECS
        } else {
            ects[k] > min_ect + CUT_MARGIN_SECS
        };
        if !should {
            continue;
        }
        let c = &mut chans[i];
        if let Some(ch) = c.running.take() {
            // 同一片重派太多次就别再切，免得来回震荡永远下不完。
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

/// 抢活：有空闲通道、待派队列空时，把全场 ect 最大的在跑通道的片抢过来，
/// 空闲通道续传（.part 已下部分保留），比一比划算才抢。
fn steal_one(
    chans: &mut Vec<Chan>,
    pending: &mut VecDeque<Chunk>,
    tx: &mpsc::Sender<Msg>,
    retried: &mut std::collections::HashMap<u64, u32>,
    log: &LogFn,
) {
    // 找空闲活通道。
    let Some(idle_i) = (0..chans.len())
        .find(|&i| !chans[i].busy && !chans[i].dead && chans[i].tx.is_some())
    else {
        return;
    };
    // 找在跑通道里 ect 最大的。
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
    // 同一片抢太多次就不再抢（防抖动）。
    if *retried.get(&piece.start).unwrap_or(&0) >= 20 {
        return;
    }
    let slow_ect = schedule::current_ect(&chans[slow_i].snap());
    let take_ect = schedule::ect_after(&chans[idle_i].snap(), piece.len());
    if take_ect >= slow_ect {
        return;
    }
    // 切掉慢通道，片回待派。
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
    c.dead = true;
    c.busy = false;
    (log)(&format!(
        "[下载器] 抢活: 空闲通道接管慢通道片, 原 ect {slow_ect:.1}s → 接手 {take_ect:.1}s"
    ));
    let _ = tx;
}

/// 兜底强切：连续多轮全场零速（真全卡了），留进度最多的一条，其余切掉重来。
fn force_cut(
    chans: &mut [Chan],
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
        c.dead = true;
        c.busy = false;
        cut += 1;
    }
    (log)(&format!("[下载器] 连续多轮零速, 强制切 {cut} 条, 待派 {} 片", pending.len()));
}

/// 派片：待派片逐片给"加上后 ect 最小"的空闲活通道；全没空闲就补拨一条死通道。
fn dispatch(
    chans: &mut Vec<Chan>,
    pending: &mut VecDeque<Chunk>,
    tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) {
    loop {
        let Some(chunk) = pending.pop_front() else {
            break;
        };
        let mut best: Option<(usize, f64)> = None;
        for (i, c) in chans.iter().enumerate() {
            if c.busy || c.dead || c.tx.is_none() {
                continue;
            }
            let v = schedule::ect_after(&c.snap(), chunk.len());
            if best.map(|(_, bv)| v < bv).unwrap_or(true) {
                best = Some((i, v));
            }
        }
        let i = match best {
            Some((i, _)) => i,
            None => {
                // 没有空闲活通道：补拨一条死通道，优先选失败少的来源。
                let Some(i) = (0..chans.len())
                    .filter(|&k| chans[k].dead && chans[k].handle.is_none())
                    .min_by_key(|&k| chans[k].fail_count)
                else {
                    pending.push_front(chunk);
                    break;
                };
                do_revive(chans, i, tx, log);
                pending.push_front(chunk);
                match (0..chans.len())
                    .find(|&k| !chans[k].busy && !chans[k].dead && chans[k].tx.is_some())
                {
                    Some(i) => i,
                    None => break,
                }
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
        match download_chunk(&mut ch, &url, &dial_host, chunk, &sent, &log).await {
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
    while let Some(frame) = body.frame().await {
        let Ok(f) = frame else { break };
        if let Some(d) = f.data_ref() {
            if d.is_empty() {
                continue;
            }
            file.write_all(d).map_err(|e| format!("写盘失败 {e}"))?;
            written += d.len() as u64;
            sent.fetch_add(d.len() as u64, Ordering::Relaxed);
            // 读满片长就停：别等服务器关流（keep-alive 不关会让 worker 卡 busy）。
            if written >= need {
                break;
            }
        }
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
