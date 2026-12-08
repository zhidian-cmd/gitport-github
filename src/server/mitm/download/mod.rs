//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! ① 探路：8KB 并发，首字节赢，其余掐断；建连成功的来源（镜像+直连）全部留用。
//! ② 三步模型：起步按来源数均分大段（测速可靠）→ 修正每 tick 跑（水位填充切尾，
//!    快源多拿慢源少拿）→ 扩容按 UI 线程数 K 补满（每忙通道切一半重派，直到分够）。
//! ③ 派发公式（用户 ect）：所有空闲通道 + 所有未建立通道一起比
//!    ect = piece ÷ 速度 + 爬坡（+ 建连时间，仅未建立），最小者胜；
//!    未建立的赢了就当场建。无速度样本的候选不参选，不用假速度。
//! ④ 事件溯源账本（ledger）：唯一的调度真值。主循环独占读帧、写盘、记账——
//!    三者紧挨着同步完成，不存在 worker 上报与磁盘真相之间的漂移。

pub(crate) mod cache;
pub(crate) mod ledger;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod schedule;

use crate::robot::h1_channel::H1Channel;
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http_body_util::BodyExt;
use ledger::{Ledger, Tail};
use schedule::{plan_cuts, plan_dispatch, deal_spans, Assignee};
use serde::Serialize;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{Seek, SeekFrom, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 巡检周期，也是速度采样周期。
const TICK: Duration = Duration::from_millis(500);
/// 速度序列长度（每 500ms 一个平滑值，超长淘汰最旧）。
const SPEED_SERIES_LEN: usize = 16;
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 僵尸判定：本段 0 字节且已重连 2 次仍无首字节、握段超此时限 → 弃段退出。
const ZOMBIE_SECS: u64 = 4;
/// 一条通道连续失败（建连/断流）这么多次就永久退出；有进展即清零。
const MAX_FAILURES: u32 = 5;
/// K 缺省自动时的硬上限（settings.downloadThreads 可压到 ≤32）。
pub(crate) const MAX_K: usize = 32;
/// 自动 K 的最小摊粒：每 64KB 最多一条通道（小文件不多开）。
const INITIAL_PIECE: u64 = 64 * 1024;
/// 长时间零进展判失败（120 轮 × 0.5s = 60s）。
const NO_PROGRESS_ROUNDS: u32 = 120;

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

/// 一条通道的全部状态：主循环独占读帧、写盘、记账、算速，无任何子任务。
/// 连接、文件、响应体都在这里；切尾直接改 end，下一帧就按新终点钳制。
struct ChanRec {
    /// 全局 id（= 账本持有者 id），单调递增，删除后不复用。
    id: u32,
    /// 所属工厂下标。
    src: usize,
    label: String,
    /// h1 连接（可重复发 Range 请求）；None = 待建/已废。
    conn: Option<H1Channel>,
    /// 当前正在读的响应体；None = 空闲/重连中。
    body: Option<hyper::body::Incoming>,
    /// 请求代次：每次发新请求 +1；在途结果代次不符即丢弃，防旧段数据写进新段。
    gen: u64,
    /// 当前段的绝对区间与写盘游标。
    start: u64,
    end: u64,
    pos: u64,
    /// 当前段对应的分片文件。
    file: Option<std::fs::File>,
    /// 当前段的请求 URL 与 host（跟跳后可能变）。
    url: String,
    dial_host: String,
    /// 首字节到达（相对被给出时刻，毫秒）。
    ttfb_ms: Option<u64>,
    /// 首片 n0（仅赢家首条通道）。
    head_bytes: Option<u64>,
    /// 每时刻平滑速度，最新在尾，外部一律取最新。
    speeds: VecDeque<f64>,
    /// 被给出时刻（TTFB 基准）。
    given_at: Option<Instant>,
    /// 累计写入（UI 用）。
    written: u64,
    /// 本期已有产出（首字节等待期不计）。
    ever_out: bool,
    /// 连续零速采样数。
    zero_streak: u32,
    /// 上一拍的写盘位置（算速用）。
    last_pos: u64,
    /// 本段连续失败（建连/断流）；有进展即清零。
    failures: u32,
    /// 本段重连次数（僵尸判定用）。
    reconnects: u32,
    /// 收到首帧的时刻（滞空重连基准）。
    last_byte: Option<Instant>,
    /// 本段拿到时刻（僵尸判定基准）。
    span_t0: Instant,
}

impl ChanRec {
    /// 速度对外一律取序列最新值（无样本 = 0，不参与派发候选）。
    fn rate(&self) -> f64 {
        self.speeds.back().copied().unwrap_or(0.0)
    }
    /// 是否空手（账本里没有它持有的段）——可接新活。
    fn is_idle(&self, ledger: &Ledger) -> bool {
        ledger.holder_span(self.id).is_none()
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
    /// 彻底删除一条通道记录（连接随 drop 关闭）。
    fn kill(&mut self, id: u32) {
        for s in &mut self.sources {
            if let Some(pos) = s.chans.iter().position(|c| c.lock().unwrap().id == id) {
                s.chans.remove(pos);
                return;
            }
        }
    }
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
    let mut wakes: FuturesUnordered<WakeFuture> = FuturesUnordered::new();
    for (j, (start, end)) in initial.iter().enumerate() {
        let si = order[j];
        let seed_conn = if si == winner { win_conn.take() } else { None };
        let id = spawn_chan(&mut reg, si, seed_conn, log);
        if si == winner {
            reg.find(id).unwrap().lock().unwrap().head_bytes = Some(head.len() as u64);
        }
        assert!(ledger.assign(*start, id), "起步指派失败");
        start_span(&mut reg, id, *start, *end, &log);
    }
    if let Some(n0) = reg.find(0).and_then(|a| a.lock().unwrap().head_bytes) {
        (log)(&format!("[下载器] 首片 {n0}B 已入账（不进速度采样）"));
    }
    // 给每条有段的通道发首个 Range 请求（赢家复用连接，其余异步建连）。
    for arc in reg.all() {
        pump_span(&arc, &mut wakes, log);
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

    // ⑤ 主循环：读帧 → 写盘 + 记账（同步）；tick → 调度 + 算速。
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
    loop {
        tokio::select! {
            Some(wake) = wakes.next() => {
                match wake {
                    Wake::Conn(id, gen, result) => {
                        if reg.find(id).map(|a| a.lock().unwrap().gen != gen).unwrap_or(true) {
                            let _ = result;
                            continue;
                        }
                        match result {
                            Ok(conn) => {
                                if let Some(arc) = reg.find(id) {
                                    arc.lock().unwrap().conn = Some(conn);
                                    send_span(&arc, &mut wakes);
                                }
                            }
                            Err(e) => {
                                if let Some(arc) = reg.find(id) {
                                    let (start, pos) = {
                                        let g = arc.lock().unwrap();
                                        (g.start, g.pos)
                                    };
                                    (log)(&format!("[下载器] 建连失败: {e}"));
                                    retry_span(&mut ledger, &mut reg, &arc, &mut wakes,
                                        id, start, pos, &log);
                                }
                            }
                        }
                    }
                    Wake::Sent(id, gen, result) => {
                        if reg.find(id).map(|a| a.lock().unwrap().gen != gen).unwrap_or(true) {
                            if let Ok((conn, _)) = result { let _ = conn; }
                            continue;
                        }
                        match result {
                            Ok((conn, resp)) => {
                                let status = resp.status();
                                if status != http::StatusCode::PARTIAL_CONTENT {
                                    let Some(arc) = reg.find(id) else {
                                        let _ = conn;
                                        continue;
                                    };
                                    // 镜像同域跟跳：3xx 的 Location 是同 host/子域就改 URL 重发。
                                    let loc = resp.headers().get(http::header::LOCATION)
                                        .and_then(|v| v.to_str().ok()).map(str::to_string);
                                    let hops = {
                                        let g = arc.lock().unwrap();
                                        g.reconnects
                                    };
                                    let jumped = if status.is_redirection() && hops < 3 {
                                        loc.and_then(|loc| {
                                            let cur = arc.lock().unwrap().url.clone();
                                            let new_url = resolve_location(&cur, &loc);
                                            let host = host_of(&new_url);
                                            if follow_allowed(&host_of(&cur), &host) {
                                                let mut g = arc.lock().unwrap();
                                                g.url = new_url;
                                                g.dial_host = host;
                                                g.reconnects += 1;
                                                (log)(&format!("[下载器] {} 跟跳 (第 {} 跳)",
                                                    g.label, g.reconnects));
                                                Some(())
                                            } else { None }
                                        }).is_some()
                                    } else { false };
                                    if jumped {
                                        arc.lock().unwrap().conn = Some(conn);
                                        send_span(&arc, &mut wakes);
                                    } else {
                                        let (start, pos) = {
                                            let g = arc.lock().unwrap();
                                            (g.start, g.pos)
                                        };
                                        (log)(&format!("[下载器] 期望 206 实得 {status}"));
                                        fail_span(&mut ledger, &mut reg, id, start, pos,
                                            &format!("期望 206 实得 {status}"), &log);
                                        let _ = conn;
                                    }
                                } else if let Some(arc) = reg.find(id) {
                                    arc.lock().unwrap().conn = Some(conn);
                                    arc.lock().unwrap().body = Some(resp.into_body());
                                    register_frame(&arc, &mut wakes);
                                }
                            }
                            Err(e) => {
                                if let Some(arc) = reg.find(id) {
                                    let (start, pos) = {
                                        let g = arc.lock().unwrap();
                                        (g.start, g.pos)
                                    };
                                    retry_span(&mut ledger, &mut reg, &arc, &mut wakes,
                                        id, start, pos, &log);
                                    let _ = e;
                                }
                            }
                        }
                    }
                    Wake::Frame(id, gen, body, frame) => {
                        // 一帧到达：同步写盘 + 账本推进 + 记账，无消息、无 await 间隙。
                        on_frame(&mut ledger, &mut reg, &mut wakes, id, gen, body, frame, &log);
                    }
                }
                if ledger.is_complete() {
                    break;
                }
                dispatch_idle(&mut ledger, &mut reg, &mut wakes, &log);
            }
            _ = ticker.tick() => {
                let done = ledger.done();
                // 速度/TTFB/零速：主循环按 TICK 间的写盘位置差算，不再有测速任务。
                let total_speed = sample_all(&mut reg, &mut ledger, &log);
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    s.speed = total_speed;
                    s.channels = reg.all().iter().map(|arc| {
                        let g = arc.lock().unwrap();
                        ChannelInfo { label: g.label.clone(), done: g.written, alive: true }
                    }).collect();
                });
                if ledger.is_complete() {
                    break;
                }
                if done > last_done {
                    last_done = done;
                    no_progress_rounds = 0;
                } else {
                    no_progress_rounds += 1;
                    if no_progress_rounds >= NO_PROGRESS_ROUNDS {
                        return Err(format!(
                            "长时间无进展（{} 轮约 {} 秒落盘停在 {}B）",
                            no_progress_rounds, no_progress_rounds * 3 / 2, done
                        ));
                    }
                }
                let r = ledger.remaining();
                // 规则① 修正：切尾（同一处改账本+文件+终点）。
                rebalance(&mut ledger, &mut reg, &mut wakes, r, log);
                // 规则② 扩容：切半产活。
                expand(&mut ledger, &mut reg, &mut wakes, max_chans, log);
            }
        }
    }

    // ⑥ 收尾：账本清零、所有 pending 已结清，直接校验合并。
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

/// 主循环的异步唤醒：建连、发请求、读帧三件事都是 future，全部塞同一个池。
enum Wake {
    /// 建连结果（通道 id, 代次, 连接）。
    Conn(u32, u64, Result<H1Channel, String>),
    /// 发请求结果（通道 id, 代次, 响应头；响应体随带回）。
    Sent(u32, u64, Result<(H1Channel, hyper::Response<hyper::body::Incoming>), String>),
    /// 一帧（通道 id, 代次, 响应体, 帧结果）；响应体带回以便再次注册。
    Frame(u32, u64, hyper::body::Incoming, Option<Result<Bytes, hyper::Error>>),
}
type WakeFuture = Pin<Box<dyn Future<Output = Wake> + Send>>;

/// 确保通道有段可跑：需要连接就建连，有连接就发 Range 请求。
fn pump_span(
    arc: &Arc<Mutex<ChanRec>>,
    wakes: &mut FuturesUnordered<WakeFuture>,
    log: &LogFn,
) {
    let (id, gen, has_conn, dial_host) = {
        let g = arc.lock().unwrap();
        (g.id, g.gen, g.conn.is_some(), g.dial_host.clone())
    };
    if !has_conn {
        let log2 = log.clone();
        wakes.push(Box::pin(async move {
            let r = probe::open_source(&dial_host, &log2).await;
            Wake::Conn(id, gen, r)
        }));
    } else {
        send_span(arc, wakes);
    }
}

/// 用现有连接发本段的 Range 请求。
fn send_span(arc: &Arc<Mutex<ChanRec>>, wakes: &mut FuturesUnordered<WakeFuture>) {
    let (id, gen, conn, req) = {
        let mut g = arc.lock().unwrap();
        let Some(conn) = g.conn.take() else { return }; // 连接被别的 future 占用时跳过
        let req = match range_req(&g.dial_host, &g.url, g.pos, g.end) {
            Ok(r) => r,
            Err(_) => {
                g.conn = Some(conn);
                return;
            }
        };
        (g.id, g.gen, conn, req)
    };
    wakes.push(Box::pin(async move {
        // send 借走 &mut conn；返回后把 conn 与响应体一起带回。
        let mut conn = conn;
        let result = conn.send(req, HEAD_BUDGET).await.map(|resp| (conn, resp));
        Wake::Sent(id, gen, result)
    }));
}

/// 给一条通道注册读帧 future：响应体从 ChanRec 取出，读完带回。
fn register_frame(
    arc: &Arc<Mutex<ChanRec>>,
    wakes: &mut FuturesUnordered<WakeFuture>,
) {
    let (id, gen, body) = {
        let mut g = arc.lock().unwrap();
        (g.id, g.gen, g.body.take())
    };
    let Some(body) = body else { return };
    wakes.push(Box::pin(async move {
        let mut b = body;
        // 只取数据帧；尾帧/ trailer 视作体结束。
        let r = match b.frame().await {
            Some(Ok(f)) => match f.into_data() {
                Ok(d) => Some(Ok(d)),
                Err(_) => None, // 尾帧：体结束
            },
            Some(Err(e)) => Some(Err(e)),
            None => None,
        };
        Wake::Frame(id, gen, b, r)
    }));
}

/// 一帧到达：同步写盘 + 账本推进 + 记账，三者紧挨着，无消息、无 await 间隙。
fn on_frame(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    id: u32,
    gen: u64,
    body: hyper::body::Incoming,
    frame: Option<Result<Bytes, hyper::Error>>,
    log: &LogFn,
) {
    let Some(arc) = reg.find(id) else { return };
    // 代次不符 = 旧段的在途帧：直接丢弃，绝不写进新段的文件。
    if arc.lock().unwrap().gen != gen {
        return;
    }
    match frame {
        Some(Ok(data)) => {
            let mut g = arc.lock().unwrap();
            g.body = Some(body);
            if g.file.is_none() || g.pos >= g.end {
                return;
            }
            // 硬终点：切尾后超出的字节不写盘也不记账。
            let n = (data.len() as u64).min(g.end - g.pos) as usize;
            if n > 0 && g.file.as_mut().unwrap().write_all(&data[..n]).is_err() {
                let (start, pos) = (g.start, g.pos);
                drop(g);
                fail_span(ledger, reg, id, start, pos, "写盘失败", log);
                return;
            }
            g.pos += n as u64;
            g.written += n as u64;
            g.last_byte = Some(Instant::now());
            g.failures = 0;
            if g.ttfb_ms.is_none() {
                if let Some(given) = g.given_at {
                    g.ttfb_ms = Some(given.elapsed().as_millis() as u64);
                    g.ever_out = true;
                }
            }
            let done = g.pos >= g.end;
            let (start, pos, end) = (g.start, g.pos, g.end);
            drop(g);
            // 账本游标 = 磁盘真相（每帧同步推进）。
            ledger.resume(id, start, pos.saturating_sub(start));
            if done {
                ledger.complete_span(id);
                arc.lock().unwrap().file = None;
                let g = arc.lock().unwrap();
                (log)(&format!("[下载器] {} 段完成 [{start}, {end})", g.label));
            } else {
                register_frame(&arc, wakes);
            }
        }
        Some(Err(e)) => {
            let (start, pos, label) = {
                let mut g = arc.lock().unwrap();
                g.conn = None;
                (g.start, g.pos, g.label.clone())
            };
            (log)(&format!("[下载器] {label} 流错误: {e}"));
            retry_span(ledger, reg, &arc, wakes, id, start, pos, log);
        }
        None => {
            let (start, pos) = {
                let g = arc.lock().unwrap();
                (g.start, g.pos)
            };
            if pos >= arc.lock().unwrap().end {
                ledger.resume(id, start, pos.saturating_sub(start));
                ledger.complete_span(id);
                arc.lock().unwrap().file = None;
            } else {
                retry_span(ledger, reg, &arc, wakes, id, start, pos, log);
            }
        }
    }
}

/// 流断：账本以磁盘为准，重连续传；超限时弃段。
fn retry_span(
    ledger: &mut Ledger,
    reg: &mut Registry,
    arc: &Arc<Mutex<ChanRec>>,
    wakes: &mut FuturesUnordered<WakeFuture>,
    id: u32,
    start: u64,
    pos: u64,
    log: &LogFn,
) {
    ledger.resume(id, start, pos.saturating_sub(start));
    let (failures, _reconnects, end, zombie) = {
        let mut g = arc.lock().unwrap();
        g.failures += 1;
        g.reconnects += 1;
        (
            g.failures,
            g.reconnects,
            g.end,
            g.reconnects >= 2 && g.ttfb_ms.is_none()
                && g.span_t0.elapsed().as_secs() >= ZOMBIE_SECS,
        )
    };
    if failures > MAX_FAILURES || zombie {
        fail_span(ledger, reg, id, start, pos, if zombie { "零字节判僵尸" } else { "连续失败" }, log);
        return;
    }
    if pos >= end {
        ledger.complete_span(id);
        arc.lock().unwrap().file = None;
        return;
    }
    arc.lock().unwrap().body = None;
    pump_span(arc, wakes, log);
}

/// 段失败：分片截到账本游标，余量交回账本，通道移除。
fn fail_span(
    ledger: &mut Ledger,
    reg: &mut Registry,
    id: u32,
    start: u64,
    cur: u64,
    why: &str,
    log: &LogFn,
) {
    let _ = cache::truncate_part(start, cur.saturating_sub(start));
    ledger.release(id);
    if let Some((si, arc)) = reg.find_src(id) {
        reg.sources[si].fail_count += 1;
        (log)(&format!("[下载器] {} 弃段: {why}", arc.lock().unwrap().label));
    }
    reg.kill(id);
}

/// 有空闲通道 + 无主块 → 按 ect 公式派。
fn dispatch_idle(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    log: &LogFn,
) {
    while let Some((start, end, _cursor)) = ledger.largest_unowned() {
        if !dispatch_tail(ledger, reg, wakes, Tail { start, end }, log) {
            break;
        }
    }
}

/// 规则① 切尾：同一处完成账本缩段、文件截断、通道终点下调。
fn rebalance(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    total_remaining: u64,
    log: &LogFn,
) {
    let mut cands: Vec<schedule::ChanView> = Vec::new();
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        if let Some((_start, end, cursor)) = ledger.holder_span(g.id) {
            if g.rate() > 0.0 {
                cands.push(schedule::ChanView {
                    id: g.id,
                    speed: g.rate(),
                    remain: end - cursor,
                    pos: cursor,
                });
            }
        }
    }
    for (id, cut) in plan_cuts(&cands, total_remaining) {
        let Some(arc) = reg.find(id) else { continue };
        let tail = ledger.shrink(id, cut);
        if tail.len() == 0 {
            continue;
        }
        let (start, label) = {
            let mut g = arc.lock().unwrap();
            let keep = cut.saturating_sub(g.start);
            if let Some(f) = g.file.as_mut() {
                let _ = f.set_len(keep);
            }
            let _ = g.file.as_mut().map(|f| f.seek(SeekFrom::Start(keep)));
            if g.pos > cut {
                g.pos = cut;
            }
            // 当前 body 里多余的字节按新终点丢弃，不写盘。
            (g.start, g.label.clone())
        };
        ledger.resume(id, start, cut.saturating_sub(start));
        dispatch_tail(ledger, reg, wakes, tail, log);
        (log)(&format!("[下载器] {label} 水位切尾 → [{}, {})", tail.start, tail.end));
    }
}

/// 规则② 扩容：忙通道切半产活。
fn expand(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    k: usize,
    log: &LogFn,
) {
    if reg.len() >= k {
        return;
    }
    let mut produced: Vec<Tail> = Vec::new();
    for arc in reg.all() {
        let mut g = arc.lock().unwrap();
        let Some((_start, end, cursor)) = ledger.holder_span(g.id) else { continue };
        let remain = end - cursor;
        if remain < schedule::MIN_KEEP * 2 {
            continue;
        }
        let mid = cursor + remain / 2;
        let tail = ledger.shrink(g.id, mid);
        if tail.len() == 0 {
            continue;
        }
        let keep = mid.saturating_sub(g.start);
        if let Some(f) = g.file.as_mut() {
            let _ = f.set_len(keep);
        }
        let _ = g.file.as_mut().map(|f| f.seek(SeekFrom::Start(keep)));
        if g.pos > mid {
            g.pos = mid;
        }
        let start = g.start;
        drop(g);
        ledger.resume(arc.lock().unwrap().id, start, mid.saturating_sub(start));
        produced.push(tail);
    }
    produced.sort_by_key(|t| std::cmp::Reverse(t.len()));
    for tail in produced {
        dispatch_tail(ledger, reg, wakes, tail, log);
    }
}

/// 派发尾巴：插回账本 + ect 选空闲通道。
fn dispatch_tail(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    tail: Tail,
    log: &LogFn,
) -> bool {
    if tail.len() == 0 {
        return true;
    }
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
    let mut idle: Vec<(u32, f64, u64)> = Vec::new();
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        if g.is_idle(ledger) && g.rate() > 0.0 {
            idle.push((g.id, g.rate(), reg.sources[g.src].ramp_ms));
        }
    }
    match plan_dispatch(piece, &idle, &[]) {
        Some(Assignee::Chan(id)) if ledger.assign(start, id) => {
            start_span(reg, id, start, end, log);
            if let Some(arc) = reg.find(id) {
                pump_span(&arc, wakes, log);
            }
            true
        }
        _ => false,
    }
}

/// 新建通道记录（无子任务）：连接由 pump_span 异步建。
fn spawn_chan(reg: &mut Registry, src: usize, seed_conn: Option<H1Channel>, log: &LogFn) -> u32 {
    let (label, dial_host, url, ip, conn) = {
        let s = &reg.sources[src];
        (s.label.clone(), s.dial_host.clone(), s.url.clone(), s.ip.clone(), seed_conn)
    };
    let id = reg.alloc_id();
    reg.sources[src].chans.push(Arc::new(Mutex::new(ChanRec {
        id,
        src,
        label: label.clone(),
        conn,
        body: None,
        gen: 0,
        start: 0,
        end: 0,
        pos: 0,
        file: None,
        url,
        dial_host,
        ttfb_ms: None,
        head_bytes: None,
        speeds: VecDeque::new(),
        given_at: None,
        written: 0,
        ever_out: false,
        zero_streak: 0,
        last_pos: 0,
        failures: 0,
        reconnects: 0,
        last_byte: None,
        span_t0: Instant::now(),
    })));
    (log)(&format!("[下载器] 新建通道 {} (ip {})", label, ip));
    id
}

/// 给通道指派一段：打开文件、重置状态。
fn start_span(reg: &Registry, id: u32, start: u64, end: u64, log: &LogFn) {
    let Some(arc) = reg.find(id) else { return };
    let mut g = arc.lock().unwrap();
    g.gen += 1;
    g.start = start;
    g.end = end;
    g.pos = start;
    g.given_at = Some(Instant::now());
    g.span_t0 = Instant::now();
    g.ttfb_ms = None;
    g.ever_out = false;
    g.zero_streak = 0;
    g.last_pos = start;
    g.failures = 0;
    g.reconnects = 0;
    g.last_byte = None;
    g.body = None;
    let (f, have) = match cache::open_part_append(start) {
        Ok(v) => v,
        Err(_) => (cache::open_part_append(start).ok().map(|(f, _)| f).unwrap(), 0),
    };
    g.pos = start + have;
    g.file = Some(f);
    let label = g.label.clone();
    drop(g);
    (log)(&format!("[下载器] {label} 领段 [{start}, {end})"));
}

/// 首字节判定（可单测）。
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

/// 速度采样（可单测）。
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

/// 主循环每拍：按写盘位置差采样速度，返回总速度。
fn sample_all(reg: &Registry, ledger: &mut Ledger, log: &LogFn) -> u64 {
    let now = Instant::now();
    let mut total = 0u64;
    for arc in reg.all() {
        let (delta, ttfb, given, ever, streak, speeds, pos, start) = {
            let g = arc.lock().unwrap();
            if ledger.holder_span(g.id).is_none() {
                continue;
            }
            let r = (
                g.pos.saturating_sub(g.last_pos),
                g.ttfb_ms,
                g.given_at,
                g.ever_out,
                g.zero_streak,
                g.speeds.clone(),
                g.pos,
                g.start,
            );
            drop(g);
            r
        };
        let (t, first) = first_byte_ttfb(ttfb, delta, given, now);
        {
            let mut g = arc.lock().unwrap();
            g.ttfb_ms = t;
            if first {
                g.ever_out = true;
            }
            g.last_pos = pos;
        }
        if t.is_some() {
            let (smooth, first_stall, new_streak) = sample_speed(&speeds, delta, ever, streak);
            let mut g = arc.lock().unwrap();
            g.speeds.push_back(smooth);
            while g.speeds.len() > SPEED_SERIES_LEN {
                g.speeds.pop_front();
            }
            g.zero_streak = new_streak;
            total += smooth as u64;
            if first_stall {
                let tail = ledger.shrink(g.id, pos);
                let keep = pos.saturating_sub(start);
                if let Some(f) = g.file.as_mut() {
                    let _ = f.set_len(keep);
                }
                g.file = None;
                g.body = None;
                let label = g.label.clone();
                drop(g);
                ledger.complete_span(arc.lock().unwrap().id);
                (log)(&format!("[下载器] {label} 零速冻结: 余量 {}B 交回", tail.len()));
                if tail.len() > 0 {
                    let _ = ledger.insert_unowned(tail.start, tail.end);
                }
            }
        }
    }
    total
}

/// 连接不可用时的兜底建连（由 pump_span 异步调用）。
/// 构造一个 Range 请求（origin-form + Host + UA + Range）。
fn range_req(dial_host: &str, url: &str, from: u64, to: u64) -> Result<hyper::Request<BoxBody>, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("URL 解析失败: {e}"))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    hyper::Request::builder()
        .method(http::Method::GET)
        .uri(pq)
        .header(http::header::HOST, dial_host)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(http::header::RANGE, format!("bytes={from}-{}", to.saturating_sub(1)))
        .body(crate::server::protocol::empty_body())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_meter.rs"]
mod meter_tests;

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests_new;
