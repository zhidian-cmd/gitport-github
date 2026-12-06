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
/// 慢通道切除阈值：ect 大于最小 ect 这么多秒就切。
const CUT_MARGIN_SECS: f64 = 1.0;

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
    mirrors.push(("直连".to_string(), url.to_string()));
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

    // ③ 片边界：剩余按来源数切一次（之后固定）。
    let n = probes.len() as u64;
    let remaining = total.saturating_sub(probe::PROBE_LEN);
    let chunk_sz = remaining.div_ceil(n.max(1)).max(1);
    let mut pending: VecDeque<Chunk> = VecDeque::new();
    for i in 0..n {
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
        "[下载器] 总 {total}B, 首片 {}B, 剩余 {remaining}B 按 {n} 来源切 {chunk_sz}B/片",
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
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                });
                // 完成：落盘总长 == 总大小且无在跑。
                if done >= total && chans.iter().all(|c| !c.busy) {
                    break;
                }
                // 四种切法试算，选总 ect 最小的（日志留档）。
                let pending_bytes: u64 = pending.iter().map(|c| c.len()).sum();
                if pending_bytes > 0 {
                    let snaps: Vec<Snap> = chans.iter().filter(|c| !c.dead).map(|c| c.snap()).collect();
                    if !snaps.is_empty() {
                        let (st, secs, _) = schedule::best_strategy(&snaps, pending_bytes);
                        (log)(&format!(
                            "[下载器] 切法试算: {st:?} 预计 {secs:.1}s, 待派 {} 片",
                            pending.len()
                        ));
                    }
                }
                // ect 体检：切掉慢于最小 ect + 1s 的在跑通道。
                cut_slow(&mut chans, &mut pending, log);
                // 派片（无可用通道则补拨一条）。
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

/// ect 体检：在跑的通道按「剩余未下 / 速度」算 ect，切掉大于最小 ect + 1s 的，至少留一条。
fn cut_slow(chans: &mut [Chan], pending: &mut VecDeque<Chunk>, log: &LogFn) {
    // 只比较有速度样本的在跑通道：刚起跑 speed=0 的别误切成"慢"。
    let busy: Vec<usize> = (0..chans.len())
        .filter(|&i| chans[i].busy && !chans[i].dead && chans[i].speed > 0.0)
        .collect();
    if busy.len() <= 1 {
        return;
    }
    let ects: Vec<f64> = busy
        .iter()
        .map(|&i| schedule::current_ect(&chans[i].snap()))
        .collect();
    let min_ect = ects.iter().cloned().fold(f64::MAX, f64::min);
    // 保留 ect 最小的那条，其余 ect 超阈值的切掉。
    let keep = ects
        .iter()
        .enumerate()
        .min_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(i, _)| busy[i])
        .unwrap();
    let mut cut = 0usize;
    for (k, &i) in busy.iter().enumerate() {
        if i == keep || ects[k] <= min_ect + CUT_MARGIN_SECS {
            continue;
        }
        let c = &mut chans[i];
        if let Some(ch) = c.running.take() {
            pending.push_back(ch);
        }
        if let Some(h) = c.handle.take() {
            h.abort();
        }
        c.tx = None;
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
                // 没有空闲活通道：补拨划算才补（ect_new 小于等现有最快通道的时间）。
                if revive_if_worth(chans, &chunk, tx, log) {
                    pending.push_front(chunk);
                    let again = (0..chans.len())
                        .find(|&i| !chans[i].busy && !chans[i].dead && chans[i].tx.is_some());
                    match again {
                        Some(i) => i,
                        None => break,
                    }
                } else {
                    pending.push_front(chunk);
                    break;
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

/// 补拨判断：没活通道必补；有活通道则比 ect_new 与等现有最快通道的时间，划算才补。
fn revive_if_worth(
    chans: &mut Vec<Chan>,
    chunk: &Chunk,
    tx: &mpsc::Sender<Msg>,
    log: &LogFn,
) -> bool {
    let Some(i) = chans.iter().position(|c| c.dead && c.handle.is_none()) else {
        return false;
    };
    let alive: Vec<usize> = (0..chans.len()).filter(|&k| !chans[k].dead).collect();
    let fastest = alive
        .iter()
        .map(|&k| schedule::current_ect(&chans[k].snap()))
        .fold(f64::MAX, f64::min);
    let avg = if alive.is_empty() {
        1.0
    } else {
        alive
            .iter()
            .map(|&k| chans[k].speed.max(1.0))
            .sum::<f64>()
            / alive.len() as f64
    };
    let new_ect = schedule::ect_new(avg, chans[i].ramp_ms, chans[i].dial_ms, chunk.len());
    (log)(&format!(
        "[下载器] 补拨评估 {}: 新 ect {new_ect:.1}s vs 等最快 {fastest:.1}s",
        chans[i].label
    ));
    if !alive.is_empty() && new_ect >= fastest {
        return false;
    }
    let c = &mut chans[i];
    let (ctx, crx) = mpsc::channel::<Chunk>(8);
    let id = c.id;
    let dial_host = c.dial_host.clone();
    let url = c.url.clone();
    let ip = c.ip.clone();
    let sent = c.sent.clone();
    let tx2 = tx.clone();
    let log2 = log.clone();
    let label = c.label.clone();
    let handle = tokio::spawn(async move {
        worker(id, dial_host, url, ip, crx, tx2, sent, log2).await;
    });
    c.tx = Some(ctx);
    c.handle = Some(handle);
    c.dead = false;
    c.busy = false;
    c.chunk_base_sent = c.sent.load(Ordering::Relaxed);
    (log)(&format!("[下载器] 补拨通道 {label} (ip {})", c.ip));
    true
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
        }
    }
    let _ = file.flush();
    let need = chunk.end - from;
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
