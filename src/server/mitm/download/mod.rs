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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 巡检周期，也是测速采样周期。
const TICK: Duration = Duration::from_millis(500);
/// 速度序列长度（每 500ms 一个平滑值，超长淘汰最旧）。
const SPEED_SERIES_LEN: usize = 16;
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

/// 跟跳只许同 host 或它的子域，防镜像把请求带到任意域。
fn follow_allowed(base: &str, new: &str) -> bool {
    new == base || new.ends_with(&format!(".{base}"))
}

/// 直连地址先跟跳一次到最终地址（github.com release 会 302 到 release-assets，
/// 通道若死守 github.com 只会拿到 302）。镜像若也 3xx 则视为该来源不可用，不在这里处理。
async fn resolve_final(url: &str, log: &LogFn) -> String {
    let mut cur = url.to_string();
    // 同 host 跳转复用同一条连接；换 host 或首次才建连。
    // open_source 会遍历全部候选 IP，不再只押第一个。
    let mut conn: Option<(String, H1Channel)> = None;
    for _ in 0..6 {
        let host = host_of(&cur);
        if conn.as_ref().map(|(h, _)| h != &host).unwrap_or(true) {
            // 换 host：先放掉旧连接，再按新 host 重开。
            drop(conn.take());
            match probe::open_source(&host, log).await {
                Ok(ch) => conn = Some((host.clone(), ch)),
                Err(_) => return cur,
            }
        }
        let ch = &mut conn.as_mut().unwrap().1;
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

/// 保存路径按文件夹处理：建好文件夹，拼上 URL 里自带的文件名。
/// 同名已存在时自动加 ` (n)` 后缀，绝不静默覆盖用户已有文件。
fn target_path(dir: &str, url: &str) -> Result<std::path::PathBuf, String> {
    let folder = std::path::Path::new(dir);
    std::fs::create_dir_all(folder).map_err(|e| format!("创建保存文件夹失败: {e}"))?;
    let name = file_name_of(url);
    let first = folder.join(&name);
    if !first.exists() {
        return Ok(first);
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (name.as_str(), String::new()),
    };
    for n in 1..=999 {
        let candidate = folder.join(format!("{stem} ({n}){ext}"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("同名文件过多(999 个)，请换保存目录".to_string())
}

/// 一条通道的共享记录。主流程独占结构性写（建/删/掐/状态翻转），
/// 测速任务只写自己的 TTFB/速度序列/零速计数，worker 只累加产出计数。
struct ChanRec {
    /// 全局 id（= 账本持有者 id），单调递增，删除后不复用。
    id: u32,
    /// 所属工厂下标。
    src: usize,
    label: String,
    /// 忙碌/空闲（账本有无持有段）。
    busy: bool,
    /// 首字节到达（相对被给出时刻，毫秒）。
    ttfb_ms: Option<u64>,
    /// 首片 n0（仅赢家首条通道）。
    head_bytes: Option<u64>,
    /// 每时刻平滑速度，最新在尾，外部一律取最新。
    speeds: VecDeque<f64>,
    /// worker 累加，测速任务采样。
    produced: Arc<AtomicU64>,
    /// 被给出时刻（TTFB 基准）。
    given_at: Option<Instant>,
    /// 指令通道用无界：send 永不因容量失败，派活可靠送达；旧指令由代次号在 worker 侧丢弃。
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    handle: Option<tokio::task::JoinHandle<()>>,
    /// 累计写入（UI 用）。
    written: u64,
    /// 本期已有产出（首字节等待期不计）。
    ever_out: bool,
    /// 连续零速采样数。
    zero_streak: u32,
    /// 掐断旗。
    killed: Arc<AtomicBool>,
    /// 首字节前重连宽限毫秒：主循环按该源 TTFB 均值刷新，worker 判僵尸时读。
    grace_ms: Arc<AtomicU64>,
    /// 切尾硬终点（原子）：主流程切尾时立即设置，worker 每帧写盘前读它钳制，
    /// 不依赖 Shrink 消息；worker 已退出时消息没人收，这个原子量仍保证边界正确。
    cut_off: Arc<AtomicU64>,
    /// 测速任务世代：每次被给出 +1，旧任务据此自查退出。
    meter_gen: u64,
    /// 当前测速任务句柄（掐断时一并 abort）。
    meter_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ChanRec {
    /// 速度对外一律取序列最新值（无样本 = 0，不参与派发候选）。
    fn rate(&self) -> f64 {
        self.speeds.back().copied().unwrap_or(0.0)
    }
    /// 是否空手（账本里没有它持有的段）——可接新活。
    fn is_idle(&self, ledger: &Ledger) -> bool {
        !self.killed.load(Ordering::Relaxed) && ledger.holder_span(self.id).is_none()
    }
}

/// 一个来源工厂（镜像/直连）：持有一组通道记录。
struct Factory {
    label: String,
    dial_host: String,
    url: String,
    ip: String,
    /// 探测实测：建连毫秒 / 首字节爬坡毫秒（派发公式的建连+爬坡项）。
    dial_ms: u64,
    ramp_ms: u64,
    /// 连续失败次数（超过上限不再给它加通道）。
    fail_count: u32,
    /// 该源的通道字典：全局 id → 共享记录。
    chans: Vec<Arc<Mutex<ChanRec>>>,
}

impl Factory {
    /// 该源已有通道的首字节耗时均值（无样本返回 0）。
    fn avg_ttfb(&self) -> u64 {
        let mut sum = 0u64;
        let mut n = 0u64;
        for c in &self.chans {
            let g = c.lock().unwrap();
            if let Some(ms) = g.ttfb_ms {
                sum += ms;
                n += 1;
            }
        }
        sum.checked_div(n).unwrap_or(0)
    }
    /// 按本源 TTFB 均值刷新所有通道的首字节宽限：max(2s, 4×均值)。
    fn refresh_grace(&self) {
        let ms = (self.avg_ttfb() * 4).max(2000);
        for c in &self.chans {
            c.lock().unwrap().grace_ms.store(ms, Ordering::Relaxed);
        }
    }
}

/// 大字典：来源工厂 + 嵌在其中的通道。只有主流程能创建/删除/掐断。
struct Registry {
    sources: Vec<Factory>,
    /// 全局通道 id 分配器，单调递增不复用。
    next_id: u32,
}

impl Registry {
    fn new(sources: Vec<Factory>) -> Self {
        Self { sources, next_id: 0 }
    }
    /// 在册通道数。
    fn len(&self) -> usize {
        self.sources.iter().map(|s| s.chans.len()).sum()
    }
    /// 按全局 id 找通道记录。
    fn find(&self, id: u32) -> Option<Arc<Mutex<ChanRec>>> {
        self.sources
            .iter()
            .flat_map(|s| s.chans.iter())
            .find(|c| c.lock().unwrap().id == id)
            .cloned()
    }
    /// 按 id 找，同时给出所属工厂下标。
    fn find_src(&self, id: u32) -> Option<(usize, Arc<Mutex<ChanRec>>)> {
        for (si, s) in self.sources.iter().enumerate() {
            for c in &s.chans {
                if c.lock().unwrap().id == id {
                    return Some((si, c.clone()));
                }
            }
        }
        None
    }
    /// 全部在册通道的共享记录快照。
    fn all(&self) -> Vec<Arc<Mutex<ChanRec>>> {
        self.sources
            .iter()
            .flat_map(|s| s.chans.iter())
            .cloned()
            .collect()
    }
    /// 分配一个全局 id。
    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
    /// 彻底掐断一条：置旗 + abort 任务 + 从字典删除，不留尸体。
    fn kill(&mut self, id: u32) {
        for s in &mut self.sources {
            if let Some(pos) = s.chans.iter().position(|c| c.lock().unwrap().id == id) {
                let arc = s.chans.remove(pos);
                let mut g = arc.lock().unwrap();
                g.killed.store(true, Ordering::Relaxed);
                if let Some(h) = g.handle.take() {
                    h.abort();
                }
                if let Some(h) = g.meter_handle.take() {
                    h.abort();
                }
                return;
            }
        }
    }
}

/// worker 上报的事件。
enum Ev {
    /// (通道, 段起点, 分片文件已有长度) —— worker 接段时把账本游标对齐到磁盘真相。
    Resumed(u32, u64, u64),
    /// (通道, 段起点, n) —— 已写 n 字节（按通道+段起点精确匹配，迟到事件作废）。
    Written(u32, u64, u64),
    /// 段完成（流到终点）。
    SpanDone(u32),
    /// 段弃置：余量交回账本（失败/僵尸），通道仍活。
    SpanGone(u32, String),
    /// 通道永久退出（段已随 SpanGone 交回）。
    ChanGone(u32, String),
    /// 测速任务发现"忙碌 + 已有产出 + 连续零速"——只发一次，恢复产出即清零。
    Stall(u32),
}

/// 主循环下发给 worker 的指令。
enum Cmd {
    /// 下载 [from, to)，gen = 主流程给出的代次号（过期指令 worker 直接丢弃）。
    Download { from: u64, to: u64, gen: u64 },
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

    // ① 工厂先建第一批连接（每源一条），建连失败的来源当场淘汰。
    struct Built {
        label: String,
        dial_host: String,
        url: String,
        ip: String,
        dial_ms: u64,
        ch: H1Channel,
    }
    // 各家并发建连：10 家里有几家超时时，不再串行叠加等待。
    let connects = futures_util::future::join_all(mirrors.iter().map(|(host, murl)| {
        let host = host.clone();
        let murl = murl.clone();
        let dial_host = host_of(&murl);
        let log = log.clone();
        async move {
            let result = probe::open_source(&dial_host, &log).await;
            (host, murl, dial_host, result)
        }
    }));
    let mut built: Vec<Built> = Vec::new();
    for (host, murl, dial_host, result) in connects.await {
        match result {
            Ok(ch) => {
                let label = if host == "直连" {
                    format!("直连 {}", ch.ip)
                } else {
                    host
                };
                built.push(Built {
                    label,
                    dial_host,
                    url: murl,
                    ip: ch.ip.clone(),
                    dial_ms: ch.dial_ms,
                    ch,
                });
            }
            Err(e) => (log)(&format!("[探路] {host} 建连失败: {e}")),
        }
    }
    if built.is_empty() {
        return Err("没有来源建连成功".to_string());
    }
    // 元信息与连接分家：连接交给 race 竞速，元信息留着建工厂。
    let built_meta: Vec<(String, String, String, String, u64)> = built
        .iter()
        .map(|b| {
            (b.label.clone(), b.dial_host.clone(), b.url.clone(), b.ip.clone(), b.dial_ms)
        })
        .collect();
    let race_chans: Vec<(u32, H1Channel, String)> = built
        .into_iter()
        .enumerate()
        .map(|(i, b)| (i as u32, b.ch, b.url))
        .collect();

    // 外包竞速：首帧先到者赢，输家连接就地断，赢家连接交还复用。
    let (probe_out, win_conn) = probe::race(race_chans, log).await?;
    let total = probe_out.total;
    let head = probe_out.head;
    let winner = probe_out.winner as usize;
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
    // 赢家排到起步第一位，确保交还的连接被复用、且赢家一定起跑。
    let mut order: Vec<usize> = (0..built_meta.len()).collect();
    order.retain(|&x| x != winner);
    order.insert(0, winner);
    let n0 = order.len().min(max_chans);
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

    // ④ 建来源工厂字典，写入大字典 Registry。
    let (ev_tx, mut ev_rx) = mpsc::channel::<Ev>(256);
    // 慢首包宽限：4×赢家首字节时间，下限 2s。
    let grace = Duration::from_millis((probe_out.ttfb_ms * 4).max(2000));
    let factories: Vec<Factory> = built_meta
        .iter()
        .enumerate()
        .map(|(i, (label, dial_host, url, ip, dial_ms))| Factory {
            label: label.clone(),
            dial_host: dial_host.clone(),
            url: url.clone(),
            ip: ip.clone(),
            dial_ms: *dial_ms,
            ramp_ms: if i == winner { probe_out.ttfb_ms } else { 0 },
            fail_count: 0,
            chans: Vec::new(),
        })
        .collect();
    let mut reg = Registry::new(factories);
    let initial: Vec<(u64, u64)> = ledger
        .spans()
        .iter()
        .take(n0)
        .map(|s| (s.start, s.end))
        .collect();
    let mut win_conn = Some(win_conn);
    for (j, (start, end)) in initial.iter().enumerate() {
        let si = order[j];
        // 赢家来源的第一条通道复用交还的连接；其余通道自会 open_chan。
        let seed_conn = if si == winner { win_conn.take() } else { None };
        let is_winner_seed = seed_conn.is_some();
        let id = spawn_chan(&mut reg, si, &ev_tx, grace, seed_conn, log);
        if is_winner_seed {
            // 仅赢家首条通道记首片 n0（探路字节不进 worker 的产出计数）。
            reg.find(id).unwrap().lock().unwrap().head_bytes = Some(head.len() as u64);
        }
        assert!(ledger.assign(*start, id), "起步指派失败");
        give_chan(&reg, id, &ev_tx, *start, *end);
    }
    if let Some(n0) = reg.find(0).and_then(|a| a.lock().unwrap().head_bytes) {
        (log)(&format!("[下载器] 首片 {n0}B 已入账（不进测速产出）"));
    }
    set_status(|s| {
        s.stage = "下载中".to_string();
        s.total = total;
        s.done = head.len() as u64;
        s.channels = reg
            .all()
            .iter()
            .map(|arc| ChannelInfo {
                label: arc.lock().unwrap().label.clone(),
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
    loop {
        tokio::select! {
            ev = ev_rx.recv() => {
                match ev {
                    Some(e) => {
                        // Stall 冻结回收产生的尾巴先交回账本，再走派发公式。
                        if let Some(tail) = apply_event(&mut ledger, &mut reg, e, log) {
                            dispatch_tail(&mut ledger, &mut reg, tail, &ev_tx,
                                grace, max_chans, log);
                        }
                        // 事件驱动派发：有通道空手且有无主块 → 立刻按公式派（不等 tick）。
                        dispatch_idle(&mut ledger, &mut reg, &ev_tx, grace, max_chans, log);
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
                // 按各源已有通道的 TTFB 均值刷新首字节宽限（无样本自动退回 2s）。
                for s in &reg.sources {
                    s.refresh_grace();
                }
                // 速度/TTFB/零速由每通道的测速任务写入字典，主循环只读最新值。
                let done = ledger.done();
                let mut total_speed = 0u64;
                for arc in reg.all() {
                    let g = arc.lock().unwrap();
                    if !g.killed.load(Ordering::Relaxed) && ledger.holder_span(g.id).is_some() {
                        total_speed += g.rate() as u64;
                    }
                }
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    s.speed = total_speed;
                    // 按在册通道顺序刷新 UI 行（新增通道补行，删除通道保证 index 仍对齐 id）。
                    let rows: Vec<(String, u64, bool)> = reg
                        .all()
                        .iter()
                        .map(|arc| {
                            let g = arc.lock().unwrap();
                            (g.label.clone(), g.written, !g.killed.load(Ordering::Relaxed))
                        })
                        .collect();
                    s.channels = rows
                        .into_iter()
                        .map(|(label, done, alive)| ChannelInfo { label, done, alive })
                        .collect();
                });
                // 完成：账本清零。
                if ledger.is_complete() {
                    break;
                }
                // 看门狗：done 60 秒不动 → 掐全部 + 失败。
                if done > last_done {
                    last_done = done;
                    no_progress_rounds = 0;
                } else {
                    no_progress_rounds += 1;
                    if no_progress_rounds >= NO_PROGRESS_ROUNDS {
                        abort_all(&mut reg);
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
                    reg.len(),
                    ledger.remaining()
                ));
                let r = ledger.remaining();
                // 规则① 修正：水位填充切尾（不增减通道），尾巴走派发公式。
                rebalance(&mut ledger, &mut reg, &ev_tx, grace, r, max_chans, log);
                // 冻结回收已由测速任务的 Stall 事件驱动（见事件分支），不再轮询影子。
                // 规则② 扩容：live < K → 每忙通道切一半产活，逐块派发公式。
                expand(&mut ledger, &mut reg, &ev_tx, grace, max_chans, log);
            }
        }
    }

    // ⑥ 收尾：账本清零即无在写字节，worker 自会停，兜底掐一遍再合并。
    abort_all(&mut reg);
    // 合并前先自检分片首尾相接、总长吻合，精确报错不写半个坏文件。
    cache::verify_parts(total)?;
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

/// 事件进账本 + 字典里的通道记录统计。
fn apply_event(ledger: &mut Ledger, reg: &mut Registry, ev: Ev, log: &LogFn) -> Option<Tail> {
    match ev {
        Ev::Resumed(id, start, have) => {
            // 以磁盘文件长度为准对齐账本游标，杜绝异步 Written 丢失造成账本虚高。
            ledger.resume(id, start, have);
            None
        }
        Ev::Written(id, start, n) => {
            ledger.written(id, start, n);
            if let Some(arc) = reg.find(id) {
                arc.lock().unwrap().written += n;
            }
            None
        }
        Ev::SpanDone(id) => {
            ledger.complete_span(id);
            if let Some(arc) = reg.find(id) {
                arc.lock().unwrap().busy = false;
            }
            None
        }
        Ev::SpanGone(id, why) => {
            // worker 退出/弃段前把分片文件截到账本游标，杜绝残留超长与后续尾巴重叠。
            if let Some((s, _e, cur)) = ledger.holder_span(id) {
                if let Err(e) = cache::truncate_part(s, cur.saturating_sub(s)) {
                    (log)(&format!("[下载器] 弃段截断分片失败: {e}"));
                }
            }
            ledger.release(id);
            if let Some((si, arc)) = reg.find_src(id) {
                reg.sources[si].fail_count += 1;
                let mut g = arc.lock().unwrap();
                g.busy = false;
                let label = g.label.clone();
                (log)(&format!("[下载器] {label} 弃段: {why}"));
            }
            None
        }
        Ev::ChanGone(id, why) => {
            // 同上：通道永久退出前兜底截断，文件边界与账本一致。
            if let Some((s, _e, cur)) = ledger.holder_span(id) {
                if let Err(e) = cache::truncate_part(s, cur.saturating_sub(s)) {
                    (log)(&format!("[下载器] 退出截断分片失败: {e}"));
                }
            }
            ledger.release(id);
            if let Some((si, arc)) = reg.find_src(id) {
                reg.sources[si].fail_count += 1;
                let label = arc.lock().unwrap().label.clone();
                (log)(&format!("[下载器] {label} 通道退出: {why}"));
            }
            // 彻底掐断：置旗 + abort + 删记录，不留尸体。
            reg.kill(id);
            None
        }
        Ev::Stall(id) => {
            // 冻结回收落点：本段已有产出却连续零速 → 连接已废。
            // 段缩到游标（余量成尾巴）、段完成、通道转闲，尾巴交回派发。
            // 首字节等待期（本期无产出）测速任务不会发 Stall，归僵尸管。
            let (_s, e, cur) = ledger.holder_span(id)?;
            if e <= cur || cur <= _s {
                return None;
            }
            let tail = ledger.shrink(id, cur);
            ledger.complete_span(id);
            if let Some(arc) = reg.find(id) {
                let mut g = arc.lock().unwrap();
                g.busy = false;
                // 硬终点立即生效：worker 下一帧就停，不依赖 Shrink 消息是否有人收。
                g.cut_off.store(cur, Ordering::Relaxed);
                if let Some(h) = g.meter_handle.take() {
                    h.abort();
                }
                let tx = g.cmd_tx.clone();
                let _ = tx.send(Cmd::Shrink { to: cur });
                let label = g.label.clone();
                (log)(&format!("[下载器] {label} 零速冻结: 余量 {}B 交回派发", tail.len()));
            }
            Some(tail)
        }
    }
}

/// 事件驱动派发：有空闲通道且有无主块 → 按公式派（不等 tick）。
fn dispatch_idle(
    ledger: &mut Ledger,
    reg: &mut Registry,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    k: usize,
    log: &LogFn,
) {
    while let Some((start, end, _cursor)) = ledger.largest_unowned() {
        if !dispatch_tail(ledger, reg, Tail { start, end }, ev_tx, grace, k, log) {
            break;
        }
    }
}

/// 规则① 修正：水位填充切尾（不增减通道），尾巴走派发公式。
fn rebalance(
    ledger: &mut Ledger,
    reg: &mut Registry,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    total_remaining: u64,
    k: usize,
    log: &LogFn,
) {
    let mut cands: Vec<schedule::ChanView> = Vec::new();
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        if g.killed.load(Ordering::Relaxed) || g.rate() <= 0.0 {
            continue;
        }
        if let Some((_start, end, cursor)) = ledger.holder_span(g.id) {
            cands.push(schedule::ChanView {
                id: g.id,
                speed: g.rate(),
                remain: end - cursor,
                pos: cursor,
            });
        }
    }
    let cuts = plan_cuts(&cands, total_remaining);
    if cuts.is_empty() {
        return;
    }
    let mut n = 0usize;
    for (id, cut) in cuts {
        let tail = ledger.shrink(id, cut);
        if tail.len() > 0 {
            if let Some(arc) = reg.find(id) {
                let g = arc.lock().unwrap();
                g.cut_off.store(cut, Ordering::Relaxed); // 硬终点立即生效，不依赖消息
                let tx = g.cmd_tx.clone();
                let _ = tx.send(Cmd::Shrink { to: cut });
            }
            dispatch_tail(ledger, reg, tail, ev_tx, grace, k, log);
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
    reg: &mut Registry,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    k: usize,
    log: &LogFn,
) {
    let live = reg.len();
    if live >= k {
        return;
    }
    let mut spawns = 0usize;
    {
        let mut produced: Vec<Tail> = Vec::new();
        for arc in reg.all() {
            let g = arc.lock().unwrap();
            if g.killed.load(Ordering::Relaxed) {
                continue;
            }
            let Some((_start, end, cursor)) = ledger.holder_span(g.id) else {
                continue;
            };
            let remain = end - cursor;
            if remain < schedule::MIN_KEEP * 2 {
                continue;
            }
            let mid = cursor + remain / 2;
            let tail = ledger.shrink(g.id, mid);
            if tail.len() > 0 {
                g.cut_off.store(mid, Ordering::Relaxed); // 硬终点立即生效
                let tx = g.cmd_tx.clone();
                let _ = tx.send(Cmd::Shrink { to: mid });
                produced.push(tail);
            }
        }
        // 逐块派发（大块优先）。
        produced.sort_by_key(|t| std::cmp::Reverse(t.len()));
        for tail in produced {
            if dispatch_tail(ledger, reg, tail, ev_tx, grace, k, log) {
                spawns += 1;
            }
        }
    }
    if spawns > 0 {
        (log)(&format!("[下载器] 扩容: +{spawns} → {} 条 (K={k})", reg.len()));
    }
}

/// 派发一块尾巴：先插回账本为无主段（账本外无栖息地），再所有空闲通道 +
/// 所有未建立通道一起比 ect，最小者胜；未建立的赢了就当场建。
/// 无候选（全无样本）→ 尾巴留在账本，等下轮有样本再派。
fn dispatch_tail(
    ledger: &mut Ledger,
    reg: &mut Registry,
    tail: Tail,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    k: usize,
    log: &LogFn,
) -> bool {
    if tail.len() == 0 {
        return true;
    }
    // 两种尾巴：① 账本里已存在的无主段（release 重派）——起点已存在，直接派；
    // ② 切尾新产生的尾巴——需 insert，重叠则拒绝（不能让两条 worker 写同一区间）。
    if !ledger.spans().iter().any(|s| s.start == tail.start)
        && !ledger.insert_unowned(tail.start, tail.end)
    {
        (log)(&format!("[下载器] 拒绝重叠尾巴 [{}, {})", tail.start, tail.end));
        return false;
    }
    let (start, end, cursor) = ledger
        .spans()
        .iter()
        .find(|s| s.start == tail.start)
        .map(|s| (s.start, s.end, s.cursor))
        .unwrap_or((tail.start, tail.end, tail.start));
    let piece = end - cursor;
    // 空闲通道候选：活着、账本里无持有段、有速度样本。
    let mut idle: Vec<(u32, f64, u64)> = Vec::new();
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        if g.is_idle(ledger) && g.rate() > 0.0 {
            idle.push((g.id, g.rate(), reg.sources[g.src].ramp_ms));
        }
    }
    // 未建立通道候选：live<K 且 fail 未超限的工厂；估速 = 该源边际容量。
    let live = reg.len();
    let mut build: Vec<(usize, f64, u64, u64)> = Vec::new();
    if live < k {
        for (si, s) in reg.sources.iter().enumerate() {
            if s.fail_count >= SOURCE_FAIL_CAP {
                continue;
            }
            let mut total_out = 0.0f64;
            let mut live_s = 0usize;
            for arc in &s.chans {
                let g = arc.lock().unwrap();
                if !g.killed.load(Ordering::Relaxed) {
                    total_out += g.rate();
                    live_s += 1;
                }
            }
            // 边际容量：源总产出 ÷ (现有通道+1)——同源每加一条，
            // 分到的是被摊薄的人均，不是又一份满速。
            build.push((si, total_out / (live_s + 1) as f64, s.ramp_ms, s.dial_ms));
        }
    }
    // 分片文件起点只能是账本段起点 start，不能用 cursor：
    // 段被 release 重派时 start 不变、cursor 已推进，若用 cursor 命名会与旧分片重叠断裂。
    // worker 打开 {start}.part 后从「start + 文件已有长度」续传，账本 cursor 由 Written 事件对齐。
    match plan_dispatch(piece, &idle, &build) {
        Some(Assignee::Chan(id)) => {
            if ledger.assign(start, id) {
                give_chan(reg, id, ev_tx, start, end);
                true
            } else {
                false
            }
        }
        Some(Assignee::Build(si)) => {
            let id = spawn_chan(reg, si, ev_tx, grace, None, log);
            if ledger.assign(start, id) {
                give_chan(reg, id, ev_tx, start, end);
                true
            } else {
                false
            }
        }
        None => false,
    }
}

/// 新建一条通道：挂在指定工厂下，用该来源的记忆 IP。
/// seed_conn = 探路赢家交还的连接，作为本通道第一条连接复用（None 则自会建连）。
fn spawn_chan(
    reg: &mut Registry,
    src: usize,
    ev_tx: &mpsc::Sender<Ev>,
    grace: Duration,
    seed_conn: Option<H1Channel>,
    log: &LogFn,
) -> u32 {
    // 先把工厂字段 clone 出来，避免后面改 reg 时借冲突。
    let (label, dial_host, url, ip) = {
        let s = &reg.sources[src];
        (s.label.clone(), s.dial_host.clone(), s.url.clone(), s.ip.clone())
    };
    let id = reg.alloc_id();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let produced = Arc::new(AtomicU64::new(0));
    let killed = Arc::new(AtomicBool::new(false));
    // 初始宽限用赢家首包；之后主循环按该源 TTFB 均值刷新这个原子量。
    let grace_ms = Arc::new(AtomicU64::new(grace.as_millis() as u64));
    let cut_off = Arc::new(AtomicU64::new(u64::MAX));
    let handle = tokio::spawn(worker(
        id,
        dial_host,
        url,
        ip.clone(),
        grace_ms.clone(),
        cmd_rx,
        ev_tx.clone(),
        produced.clone(),
        cut_off.clone(),
        seed_conn,
        log.clone(),
    ));
    reg.sources[src].chans.push(Arc::new(Mutex::new(ChanRec {
        id,
        src,
        label: label.clone(),
        busy: false,
        ttfb_ms: None,
        head_bytes: None,
        speeds: VecDeque::new(),
        produced,
        given_at: None,
        cmd_tx,
        handle: Some(handle),
        written: 0,
        ever_out: false,
        zero_streak: 0,
        killed,
        grace_ms,
        cut_off,
        meter_gen: 0,
        meter_handle: None,
    })));
    (log)(&format!("[下载器] 新建通道 {} (ip {})", label, ip));
    id
}

/// 首字节判定（可单测）：本期还没记 TTFB 且本拍首次见到产出 → 记 (now − 被给出时刻)。
fn first_byte_ttfb(
    ttfb_ms: Option<u64>,
    delta: u64,
    given: Option<Instant>,
    now: Instant,
) -> (Option<u64>, bool) {
    if ttfb_ms.is_none() && delta > 0 {
        if let Some(g) = given {
            return (Some(now.saturating_duration_since(g).as_millis() as u64), true);
        }
    }
    (ttfb_ms, false)
}

/// 测速任务单拍的纯计算结果（可单测）：吃本拍产出差，返回 (平滑速度, 是否首次零速通知)。
/// 规则：首字节那一拍就开始记（不跳拍）；平滑 = 最新×0.6 + inst×0.4；
/// inst = 本拍差值 ×2（500ms→每秒）；超 16 淘汰最旧。
fn sample_speed(
    speeds: &VecDeque<f64>,
    delta: u64,
    ever_out: bool,
    zero_streak: u32,
) -> (f64, bool, u32) {
    let inst = delta as f64 * 2.0;
    let prev = speeds.back().copied().unwrap_or(0.0);
    let smooth = prev * 0.6 + inst * 0.4;
    let stall = ever_out && delta == 0;
    let new_streak = if stall { zero_streak + 1 } else { 0 };
    (smooth, stall && zero_streak == 0, new_streak)
}

/// 每通道一个测速任务（由"给出通道"时 spawn）。
/// 只写本通道的 TTFB/速度序列/零速计数，并向主流程发通知；不碰账本。
/// 退出：记录被删 / 掐断旗置位 / 世代变化（状态转闲后重新给出时世代+1）。
async fn meter_task(
    arc: Arc<Mutex<ChanRec>>,
    gen: u64,
    ev: mpsc::Sender<Ev>,
) {
    let (id, produced, killed) = {
        let g = arc.lock().unwrap();
        (g.id, g.produced.clone(), g.killed.clone())
    };
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last = produced.load(Ordering::Relaxed);
    loop {
        ticker.tick().await;
        if killed.load(Ordering::Relaxed) {
            return;
        }
        let cur = produced.load(Ordering::Relaxed);
        let delta = cur.saturating_sub(last);
        last = cur;
        // 首字节：首次观察到非零增量 → 记 TTFB = now − 被给出时刻。
        let mut notify_stall = false;
        {
            let mut g = arc.lock().unwrap();
            if g.killed.load(Ordering::Relaxed) || g.meter_gen != gen {
                return;
            }
            let (ttfb, first) = first_byte_ttfb(g.ttfb_ms, delta, g.given_at, Instant::now());
            g.ttfb_ms = ttfb;
            if first {
                g.ever_out = true;
            }
            // 从首字节到达那一拍起记速度；首字节未到前不记（等待期归僵尸管）。
            if g.ttfb_ms.is_some() {
                let (smooth, first_stall, streak) =
                    sample_speed(&g.speeds, delta, g.ever_out, g.zero_streak);
                g.speeds.push_back(smooth);
                while g.speeds.len() > SPEED_SERIES_LEN {
                    g.speeds.pop_front();
                }
                g.zero_streak = streak;
                notify_stall = first_stall;
            }
        }
        if notify_stall {
            let _ = ev.send(Ev::Stall(id)).await;
        }
    }
}

/// 把一条通道"给出"：翻忙碌、记被给出时刻、清本期状态、起测速任务。
/// 只有主流程调用；worker 收到 Download 后才开始累加产出计数。
fn give_chan(reg: &Registry, id: u32, ev_tx: &mpsc::Sender<Ev>, from: u64, to: u64) {
    let Some(arc) = reg.find(id) else { return };
    let gen = {
        let mut g = arc.lock().unwrap();
        if let Some(h) = g.meter_handle.take() {
            h.abort();
        }
        g.meter_gen = g.meter_gen.wrapping_add(1);
        g.busy = true;
        g.given_at = Some(Instant::now());
        g.ttfb_ms = None;
        g.ever_out = false;
        g.zero_streak = 0;
        g.produced.store(0, Ordering::Relaxed);
        g.cut_off.store(to, Ordering::Relaxed); // 新段的硬终点 = 本段终点
        g.meter_gen
    };
    let handle = tokio::spawn(meter_task(arc.clone(), gen, ev_tx.clone()));
    arc.lock().unwrap().meter_handle = Some(handle);
    let tx = arc.lock().unwrap().cmd_tx.clone();
    // 指令带代次号：worker 只认 >= 自己已处理代次的 Download，旧的丢弃不写盘。
    let _ = tx.send(Cmd::Download { from, to, gen });
}

/// 掐掉所有 worker（下载结束/失败时；worker 平时自己停，这里是兜底）。
fn abort_all(reg: &mut Registry) {
    for arc in reg.all() {
        let mut g = arc.lock().unwrap();
        if let Some(h) = g.handle.take() {
            h.abort();
        }
        if let Some(h) = g.meter_handle.take() {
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
    mut url: String,
    ip: String,
    grace_ms: Arc<AtomicU64>,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    ev: mpsc::Sender<Ev>,
    produced: Arc<AtomicU64>,
    cut_off: Arc<AtomicU64>,
    seed_conn: Option<H1Channel>,
    log: LogFn,
) {
    // 探路赢家交还的连接直接作为第一条连接复用，省一次建连。
    let mut conn: Option<H1Channel> = seed_conn;
    let mut failures = 0u32;
    // 镜像跟跳：当前 host 与已跳次数（同域最多 3 跳）。
    let mut current_host = dial_host.clone();
    let mut hops = 0u32;
    // 已处理的最大代次：队列里残留的旧 Download（段已被切走/重派）一律跳过，不写盘。
    let mut last_gen = 0u64;
    'outer: loop {
        // 等一条不过期的 Download 指令。通道被 abort → recv 错误 → 退出。
        let (from, to) = loop {
            match cmd_rx.recv().await {
                Some(Cmd::Download { from, to, gen }) => {
                    if gen < last_gen {
                        continue; // 过期指令：段已不属于本通道，丢弃。
                    }
                    last_gen = gen;
                    break (from, to);
                }
                // Shrink 不该出现在段外（段内 select 已处理）；丢了也无害。
                Some(Cmd::Shrink { .. }) => continue,
                None => return,
            }
        };
        let (mut file, have) = match cache::open_part_append(from) {
            Ok(v) => v,
            Err(e) => {
                let _ = ev.send(Ev::ChanGone(id, e)).await;
                return;
            }
        };
        // 磁盘真相优先：先让账本把游标对齐到文件已有长度，再决定是否续传/完成。
        let _ = ev.send(Ev::Resumed(id, from, have)).await;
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
                // 同 host 复用原 IP 建连；跟跳到子域则按新 host 重新选 IP。
                let opened = if current_host == dial_host {
                    open_chan(&current_host, &ip, &log).await
                } else {
                    probe::open_source(&current_host, &log).await
                };
                match opened {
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
            let Ok(req) = range_req(&current_host, &url, pos, to) else {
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
            if resp.status().is_redirection() && hops < 3 {
                let loc = resp
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if let Some(loc) = loc {
                    let new_url = resolve_location(&url, &loc);
                    let new_host = host_of(&new_url);
                    if follow_allowed(&current_host, &new_host) {
                        drop(resp); // 3xx 体不读，连接作废重开，避免 h1 流错位。
                        conn = None;
                        url = new_url;
                        if new_host != current_host {
                            current_host = new_host;
                        }
                        hops += 1;
                        (log)(&format!(
                            "[下载器] {id} 跟跳到 {} (第 {hops} 跳)",
                            host_of(&url)
                        ));
                        continue 'span;
                    }
                }
            }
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
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
                                    let _ = ev.send(Ev::SpanDone(id)).await;
                                    continue 'outer;
                                }
                            }
                            Some(Cmd::Download { .. }) => {}
                            None => {
                                if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
                                return;
                            }
                        }
                    }
                    frame = body.frame() => {
                        match frame {
                            Some(Ok(f)) => {
                                // 主流程切尾会同步压低 cut_off（不依赖 Shrink 消息）。
                                // 每帧写盘前据此收紧硬终点；worker 已退出时这条就够了。
                                let limit = cut_off.load(Ordering::Relaxed);
                                if limit < end {
                                    end = limit;
                                    if pos > end {
                                        let keep = end - from;
                                        if file.set_len(keep).is_ok() {
                                            let _ = file.seek(SeekFrom::Start(keep));
                                        }
                                        pos = end;
                                        batch = 0;
                                    }
                                }
                                if pos >= end {
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
                                    let _ = ev.send(Ev::SpanDone(id)).await;
                                    continue 'outer;
                                }
                                let Some(d) = f.data_ref() else { continue };
                                if d.is_empty() { continue; }
                                let n = (d.len() as u64).min(end - pos) as usize;
                                if let Err(e) = file.write_all(&d[..n]) {
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
                                    let _ = ev.send(Ev::SpanGone(id, format!("写盘失败 {e}"))).await;
                                    let _ = ev.send(Ev::ChanGone(id, format!("写盘失败 {e}"))).await;
                                    return;
                                }
                                pos += n as u64;
                                got += n as u64;
                                batch += n as u64;
                                produced.fetch_add(n as u64, Ordering::Relaxed);
                                last_byte = Instant::now();
                                failures = 0;
                                if batch >= REPORT_BYTES {
                                    let _ = ev.send(Ev::Written(id, from, batch)).await;
                                    batch = 0;
                                }
                                if pos >= end {
                                    if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
                                    let _ = ev.send(Ev::SpanDone(id)).await;
                                    continue 'outer;
                                }
                            }
                            Some(Err(e)) => {
                                conn = None;
                                failures += 1;
                                if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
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
                                if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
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
                                if batch > 0 { let _ = ev.send(Ev::Written(id, from, batch)).await; }
                                let _ = ev.send(Ev::SpanGone(id, "本段超时零字节, 判僵尸".to_string())).await;
                                let _ = ev.send(Ev::ChanGone(id, "本段超时零字节, 判僵尸".to_string())).await;
                                return;
                            }
                            // 宽限从字典派生：该源 TTFB 均值刷新到这个原子量。
                            let grace = Duration::from_millis(grace_ms.load(Ordering::Relaxed));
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
#[cfg(test)]
#[path = "../../../tests/server/mitm/download_meter.rs"]
mod meter_tests;

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests_new;
