//! 独立下载器：连接归池子按来源共享，段边界与游标只在账本存一份，主循环独占读帧/写盘/记账（磁盘长度 == 账本游标恒成立）。

pub(crate) mod cache;
pub(crate) mod channel;
pub(crate) mod dialpool;
pub(crate) mod drive;
pub(crate) mod first_win;
pub(crate) mod ledger;
pub(crate) mod meter;
pub(crate) mod probe;
pub(crate) mod schedule;
pub(crate) mod worker;

use crate::pool::ledger::H2Upstream;
use crate::server::upstream::{self};
use crate::util::LogFn;
use channel::{Factory, Registry, spawn_chan};
use dialpool::DialPool;
use drive::{
    Wake, WakeFuture, fail_span, on_frame, pump_span, redial_span, register_frame, retry_span,
    send_span,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use ledger::{Ledger, Tail};
use schedule::{plan_dispatch, deal_spans};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 巡检周期，也是速度采样周期。
const TICK: Duration = Duration::from_millis(500);
/// 显示采样周期：独立于调度 tick，速度与进度按这个节奏刷新。
const UI_TICK: Duration = Duration::from_millis(100);
/// 单请求响应头预算。
pub(crate) const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// K 缺省自动时的硬上限（settings.downloadThreads 可压到 ≤32）。
pub(crate) const MAX_K: usize = 32;
/// 长时间零进展判失败（120 轮 × 0.5s = 60s）。
const NO_PROGRESS_ROUNDS: u32 = 120;
/// 单段零字节停滞上限：探测吐过首帧、起跑却一直不吐数据的源会把段死攥着，
/// 到点弃段重派，别让一条僵源拖死整单（实测卡在 81% 就是这个）。
/// 取 15s：探测成功的慢镜像起跑响应头可能要 6~10s，6s 会误杀；15s 给足机会仍不出字节才回收。
const STALL_SECS: u64 = 15;

/// 单个来源的对外状态（UI 只显示在用的镜像，一个镜像一行；内部条目不外显）。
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
    /// 浏览器转交 = true（完成后按开关收窗）；UI 手输 = false。
    pub from_browser: bool,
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
            from_browser: false,
        }
    }
}

static STATUS: OnceLock<Mutex<DownloadStatus>> = OnceLock::new();
fn status_slot() -> &'static Mutex<DownloadStatus> {
    STATUS.get_or_init(|| Mutex::new(DownloadStatus::default()))
}

/// 总落盘字节（含首片）——恒等于账本 done，独立采样任务读它算速度与进度。
pub(crate) static TOTAL_DONE: AtomicU64 = AtomicU64::new(0);

/// run() 存活期间挂着采样任务，任何 return 都随 Drop 掐掉；UI 进度采样与首包胜出共用。
pub(crate) struct SamplerGuard(tokio::task::JoinHandle<()>);
impl Drop for SamplerGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 速度采样（与首包胜出同口径）：100ms 一拍读 TOTAL_DONE，速度 = 相邻两拍差值 ÷ 实际经过时间；每拍回调 (速度, 当前字节)。
pub(crate) fn spawn_speed_sampler(
    mut on_tick: impl FnMut(u64, u64) + Send + 'static,
) -> SamplerGuard {
    SamplerGuard(tokio::spawn(async move {
        let mut prev = TOTAL_DONE.load(Ordering::Relaxed);
        let mut at = Instant::now();
        loop {
            tokio::time::sleep(UI_TICK).await;
            let now_at = Instant::now();
            let elapsed = now_at.duration_since(at).as_secs_f64();
            let now = TOTAL_DONE.load(Ordering::Relaxed);
            let speed = (now.saturating_sub(prev) as f64 / elapsed.max(0.001)) as u64;
            prev = now;
            at = now_at;
            on_tick(speed, now);
        }
    }))
}

/// 查当前下载进度。
pub fn status() -> DownloadStatus {
    status_slot().lock().unwrap().clone()
}

fn set_status(f: impl FnOnce(&mut DownloadStatus)) {
    let mut g = status_slot().lock().unwrap();
    f(&mut g);
}

/// 来源级状态快照：done = 已清账累计 + 在传实时累计，alive = 还有数据在传；镜像列表稳定，UI 不跳。
fn source_infos(reg: &Registry) -> Vec<ChannelInfo> {
    reg.sources
        .iter()
        .map(|s| {
            let live: u64 = s.chans.iter().map(|c| c.lock().unwrap().written).sum();
            ChannelInfo {
                label: s.label.clone(),
                done: s.done_bytes + live,
                alive: !s.chans.is_empty(),
            }
        })
        .collect()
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
    let Ok(u) = http::Uri::try_from(base) else {
        return loc.to_string();
    };
    let (Some(scheme), Some(authority)) = (u.scheme_str(), u.authority()) else {
        return loc.to_string();
    };
    if loc.starts_with('/') {
        return format!("{scheme}://{authority}{loc}");
    }
    let dir = u.path().rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    format!("{scheme}://{authority}{dir}/{loc}")
}

/// Range 惯例：to 为开区间端点；全部 Range 请求（续传/探测/首包胜出）由此一处出。
pub(crate) fn range_req(
    url: &str,
    from: u64,
    to: u64,
) -> Result<hyper::Request<upstream::BoxBody>, String> {
    upstream::get_range(url, from, to.saturating_sub(1), std::iter::empty())
}

/// 分段下载专用：机器人拨号但不入公共池——表内走竞速/串发，表外走 memo+by-name（成败簿记回 memo），
/// 只是跳过 store_h2。通道交给调用方塞进 download 副本池，不受 20s 闲置焚毁。
pub(crate) async fn dial_detached(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    use crate::robot::route_store::{memo_evict, memo_ips, memo_put};
    if crate::robot::route::dial_targets(host).is_some() {
        crate::robot::dial_upstream_detached(host, log).await
    } else {
        let ips = memo_ips(host);
        let (up, used, failed) = crate::robot::dial_by_name_detached(host, &ips, log).await?;
        for ip in &failed {
            memo_evict(host, ip);
        }
        if ips.is_empty() || used != ips {
            memo_put(host, used);
        }
        Ok(up)
    }
}

/// 来源清单+探路（首包胜出专用）：镜像注册表 → 直连跟跳 → 每源并发走公共池取通道。
/// with_mirrors=false 只直连（带 token 的私有包不给镜像）；follow_log=false 不记跟跳行。
pub(crate) async fn collect_sources(
    url: &str,
    with_mirrors: bool,
    follow_log: bool,
    log: &LogFn,
) -> Vec<(String, String, String, Result<H2Upstream, String>)> {
    let mut sources: Vec<(String, String)> = if with_mirrors {
        crate::settings::worker_mirrors()
            .into_iter()
            .filter(|w| w.on && !w.invalid)
            .map(|w| (host_of(&w.url), mirror_url(&w.url, &w.template, url)))
            .collect()
    } else {
        Vec::new()
    };
    let direct_url = resolve_final(url, log).await;
    if follow_log && direct_url != url {
        (log)(&format!(
            "[下载器] 直连跟跳: {} -> {}",
            host_of(url),
            host_of(&direct_url)
        ));
    }
    sources.push(("直连".to_string(), direct_url));
    // 各家并发取通道：10 家里有几家超时时，不再串行叠加等待。
    futures_util::future::join_all(sources.iter().map(|(host, murl)| {
        let host = host.clone();
        let murl = murl.clone();
        let dial_host = host_of(&murl);
        let log = log.clone();
        async move {
            let up = probe::open_source(&dial_host, &log).await;
            (host, murl, dial_host, up)
        }
    }))
    .await
}

/// 建连收齐窗口：第一条通道建好后等 1.5s，期间全建完就提前发车，否则等满即发车（慢源出局）。
const DIAL_GATHER: Duration = Duration::from_millis(1500);

/// 分段下载来源清单：镜像 + 直连，全部机器人 detached 拨号、并发，建好即入副本池。
/// 直连不在这里预跟跳——跳转统一交给探测阶段处理（直连镜像都管跳）。
/// 返回 (基础label, 最终url, dial_host, 连接)。
async fn collect_detached(
    url: &str,
    log: &LogFn,
    pool: &DialPool,
) -> Vec<(String, String, String, H2Upstream)> {
    let mut sources: Vec<(String, String)> = crate::settings::worker_mirrors()
        .into_iter()
        .filter(|w| w.on && !w.invalid)
        .map(|w| (host_of(&w.url), mirror_url(&w.url, &w.template, url)))
        .collect();
    sources.push(("直连".to_string(), url.to_string()));
    let total = sources.len();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<
        Option<(String, String, String, H2Upstream)>,
    >(total);

    let mut handles = Vec::new();
    for (host, murl) in sources {
        let dial_host = host_of(&murl);
        let log = log.clone();
        let pool = pool.clone();
        let tx = tx.clone();
        handles.push(tokio::spawn(async move {
            let up = dial_detached(&dial_host, &log).await;
            let row = match up {
                Ok(up) => {
                    pool.insert(&dial_host, up.clone());
                    Some((host, murl, dial_host, up))
                }
                Err(e) => {
                    (log)(&format!("[探路] {} 建连失败: {e}", host));
                    None
                }
            };
            let _ = tx.send(row).await;
        }));
    }
    drop(tx);

    // 收齐：拿到第一条结果后开 1.5s 窗口；全建完提前结束，否则窗口到就发车。
    let mut built = Vec::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        if built.len() >= total {
            break;
        }
        match deadline {
            Some(dl) => {
                let remain = dl.saturating_duration_since(tokio::time::Instant::now());
                if remain.is_zero() {
                    break;
                }
                match tokio::time::timeout(remain, rx.recv()).await {
                    Ok(Some(row)) => built.extend(row),
                    Ok(None) => break,
                    Err(_) => break, // 窗口到，慢源放弃
                }
            }
            None => match rx.recv().await {
                Some(row) => {
                    deadline = Some(tokio::time::Instant::now() + DIAL_GATHER);
                    built.extend(row);
                }
                None => break,
            },
        }
    }
    // 收齐窗口外的拨号任务就地掐掉，不留后台。
    for h in &handles {
        h.abort();
    }
    built
}

/// 直连先跟跳到最终地址（release 会 302 到 release-assets，死守原 host 只拿到 302）；镜像自身 3xx 不在这里处理。
async fn resolve_final(url: &str, log: &LogFn) -> String {
    let mut cur = url.to_string();
    // 同 host 跳转复用同一条池通道；换 host 或首次才取。
    let mut conn: Option<(String, H2Upstream)> = None;
    for _ in 0..6 {
        let host = host_of(&cur);
        if conn.as_ref().map(|(h, _)| h != &host).unwrap_or(true) {
            drop(conn.take());
            match probe::open_source(&host, log).await {
                Ok(ch) => conn = Some((host.clone(), ch)),
                Err(_) => return cur,
            }
        }
        let up = conn.as_ref().unwrap().1.clone();
        let req = match range_req(&cur, 0, 1) {
            Ok(r) => r,
            Err(_) => return cur,
        };
        let Ok((resp, _ms)) = upstream::stream_on(&up, &req, &None, HEAD_BUDGET).await else {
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

/// 从 URL 取 host（authority 原样含端口；无 scheme 的裸串回退按 `/` 切首段）。
fn host_of(url: &str) -> String {
    match http::Uri::try_from(url) {
        Ok(u) => u
            .authority()
            .map(|a| a.as_str().to_string())
            .unwrap_or_default(),
        Err(_) => url.split('/').next().unwrap_or_default().to_string(),
    }
}

/// 建好文件夹拼上名字；同名已存在自动加 ` (n)` 后缀，绝不静默覆盖。
fn target_path_named(dir: &str, name: &str) -> Result<std::path::PathBuf, String> {
    let folder = std::path::Path::new(dir);
    std::fs::create_dir_all(folder).map_err(|e| format!("创建保存文件夹失败: {e}"))?;
    let first = folder.join(name);
    if !first.exists() {
        return Ok(first);
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    for n in 1..=999 {
        let candidate = folder.join(format!("{stem} ({n}){ext}"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("同名文件过多(999 个)，请换保存目录".to_string())
}

/// 从 URL 末尾取文件名；剥查询串、只留最后一段、过滤目录分隔符，空名兜底。
fn file_name_of(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let name = without_query
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin");
    name.rsplit('\\')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("download.bin")
        .to_string()
}

/// 保存路径：URL 自带文件名（分段模式用）。
fn target_path(dir: &str, url: &str) -> Result<std::path::PathBuf, String> {
    target_path_named(dir, &file_name_of(url))
}

/// 落盘文件名：服务器给了名字（Content-Disposition）就优先用，没有才退回 URL 末段。
/// release-assets 这类签名 URL 末段是 UUID，必须靠服务器名才能落出带后缀的正确文件名。
fn target_path_named_or_url(
    dir: &str,
    url: &str,
    name: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    match name {
        Some(n) => target_path_named(dir, n),
        None => target_path(dir, url),
    }
}

/// 从 Content-Disposition 的 filename 取名字（无则 None）；只留最后一段，防镜像塞路径。
pub(crate) fn disposition_name(headers: &hyper::HeaderMap) -> Option<String> {
    let cd = headers
        .get(http::header::CONTENT_DISPOSITION)?
        .to_str()
        .ok()?;
    for part in cd.split(';') {
        let part = part.trim();
        let Some(raw) = part
            .strip_prefix("filename=")
            .or_else(|| part.strip_prefix("filename*="))
        else {
            continue;
        };
        let name = raw
            .trim()
            .trim_matches('"')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if !name.is_empty() && name != "." && name != ".." {
            return Some(name.to_string());
        }
    }
    None
}

/// 分流唯一判据：codeload 不认 Range 走首包胜出，其余走分段；规则只写这一处。
fn takes_first_win(url: &str) -> bool {
    host_of(url).eq_ignore_ascii_case("codeload.github.com")
}

/// 取消标志：主循环巡检拍与 first_win 重试环各自认领，置位即停并清缓存。
static CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 中途取消当前下载：置标志即返，主循环在下一拍收尾（清 .cache/tmp、状态置已取消）。
pub fn cancel() {
    CANCEL.store(true, Ordering::Relaxed);
}

fn cancelled() -> bool {
    CANCEL.swap(false, Ordering::Relaxed)
}

/// 启动一次下载（后台任务，不阻塞 webui）。`from_browser`：浏览器转交 = true。
pub fn start(url: String, path: String, log: LogFn, from_browser: bool) -> Result<(), String> {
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
            from_browser,
            ..DownloadStatus::default()
        };
    }
    let first_win = takes_first_win(&url);
    tokio::spawn(async move {
        let result = if first_win {
            first_win::run(&url, &path, &log).await
        } else {
            worker::run(&url, &path, &log).await
        };
        match result {
            Ok(()) => {
                // 浏览器转交 + 开关开 + 真正下完（取消/失败不收）→ 收窗缩回托盘。
                let done = status_slot().lock().unwrap().stage == "完成";
                if from_browser
                    && done
                    && crate::settings::download_done_hide_window()
                {
                    crate::desktop::hide_via_proxy();
                }
            }
            Err(e) => {
                (log)(&format!("[下载器] {url} 失败: {e}"));
                set_status(|s| {
                    s.running = false;
                    s.stage = "失败".to_string();
                    s.error = e;
                });
            }
        }
    });
    Ok(())
}

async fn run(url: &str, path: &str, log: &LogFn) -> Result<(), String> {
    // 新任务计数清零（上一任务的残留在此清掉，首片落盘后再写入真值）。
    TOTAL_DONE.store(0, Ordering::Relaxed);
    // 独立显示采样：任务诞生即启动，探测期如实显示 0；100ms 一拍与调度 tick 解耦，
    // run() 任何 return 随 Drop 掐掉。
    let _ui = spawn_speed_sampler(|speed, now| {
        set_status(|s| {
            s.speed = speed;
            s.done = now;
            if s.total > 0 {
                s.percent = now as f64 / s.total as f64 * 100.0;
            }
        });
    });
    // ① 建本次私有副本池：直连+镜像全部机器人 detached 拨号，不进公共池、不受 20s 焚毁。
    // 池句柄随函数返回 drop —— 整池通道随之关闭，不留僵尸连接。
    let pool = DialPool::new();
    let connects = collect_detached(url, log, &pool).await;
    struct Built {
        label: String,
        url: String,
        up: H2Upstream,
    }
    let built: Vec<Built> = connects
        .into_iter()
        .map(|(host, murl, _dial_host, up)| {
            let label = if host == "直连" {
                format!("直连 {}", up.ip)
            } else {
                host
            };
            Built { label, url: murl, up }
        })
        .collect();
    if built.is_empty() {
        DialPool::clear_current();
        return Err("没有来源建连成功".to_string());
    }
    // 探测流去抢首字节（副本池通道上开流）；跳转由探测阶段统一跟到底。
    let probe_chans: Vec<(u32, H2Upstream, String)> = built
        .iter()
        .enumerate()
        .map(|(i, b)| (i as u32, b.up.clone(), b.url.clone()))
        .collect();

    // 并发探测：256KB 试探片，遇跳转机器人重拨重跑，取到首个真实首帧拿总大小与首片。
    let probe_out = probe::first_head(probe_chans, &pool, log).await;
    // 探测期取消：主循环还没起，此处认领标志就地收尾。
    if cancelled() {
        let _ = std::fs::remove_dir_all(cache::cache_dir());
        DialPool::clear_current();
        set_status(|s| {
            s.running = false;
            s.stage = "已取消".to_string();
        });
        return Ok(());
    }
    let probe_out = match probe_out {
        Ok(p) => p,
        Err(e) => {
            DialPool::clear_current();
            return Err(e);
        }
    };
    let total = probe_out.total;
    let head = probe_out.head;
    let name = probe_out.name;

    // ② 目标 + 缓存 + 首片 + 账本。文件名优先用服务器给的，取不到才退回 URL 末段。
    let full_path = target_path_named_or_url(path, url, name.as_deref())?;
    cache::reset()?;
    (log)(&format!("[下载器] 落盘: {}", full_path.display()));
    std::fs::write(cache::part_path(0), &head).map_err(|e| format!("写首片失败: {e}"))?;
    TOTAL_DONE.store(head.len() as u64, Ordering::Relaxed);
    let mut ledger = Ledger::new(head.len() as u64, total);

    // ③ 探测存活的源：url/dial_host/通道/爬坡全用跟跳后的终值；探测失败的源出局。
    // 每条存活通道带自己的首字节爬坡入副本池（探测阶段已 insert 终值 host）。
    let mut alive: Vec<(String, String, String, u64)> = Vec::new();
    for (b, s) in built.iter().zip(probe_out.sources.iter()) {
        if let Some((url, dial_host, _up, ttfb)) = s {
            alive.push((b.label.clone(), url.clone(), dial_host.clone(), *ttfb));
        } else {
            (log)(&format!("[下载器] {} 探测失败, 出局", b.label));
        }
    }
    if alive.is_empty() {
        DialPool::clear_current();
        return Err("没有来源拿到真实首帧".to_string());
    }
    // 段失败重派的上限：以存活源数为界，不让单一源无限堆叠。
    let max_chans = alive.len().max(1);

    // ④ 起步均分：每个存活源一段，不测速——活着的镜像闲置就是浪费。
    // 段与来源按天然顺序对齐。
    let n0 = alive.len();
    ledger.seed(deal_spans(head.len() as u64, total, n0 as u32));
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 起步均分 {} 段",
        head.len(),
        ledger.spans().len()
    ));

    // ⑤ 建来源工厂字典，写入大字典 Registry（通道本体在副本池，工厂只管自己的流）。
    let factories: Vec<Factory> = alive
        .into_iter()
        .map(|(label, url, dial_host, ttfb)| Factory {
            label,
            dial_host,
            url,
            built_round: 0,
            ramp_ms: ttfb,
            fail_count: 0,
            last_rate: 0.0,
            done_bytes: 0,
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
    (log)(&format!("[下载器] 首片 {}B 已入账", head.len()));
    let mut wakes: FuturesUnordered<WakeFuture> = FuturesUnordered::new();
    for (si, (start, _end)) in initial.iter().enumerate() {
        // 副本池通道探测期已备好：起步直接开流，零等待零重拨。
        let id = spawn_chan(&mut reg, si);
        assert!(ledger.assign(*start, id), "起步指派失败");
        start_span(&mut ledger, &mut reg, id, *start)?;
    }
    // 给每条有段的流发首个 Range 请求（通道从副本池按 host 现取）。
    for arc in reg.all() {
        pump_span(&arc, &mut wakes, log);
    }
    set_status(|s| {
        s.stage = "下载中".to_string();
        s.total = total;
        s.done = head.len() as u64;
        // UI 只显示在用的镜像：按来源渲染，一个镜像一行，不随内部条目增删乱跳。
        s.channels = source_infos(&reg);
    });

    // ⑥ 主循环：读帧 → 写盘 + 记账（同步）；tick → 巡检。测速/切尾/扩容一律不做。
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
    loop {
        tokio::select! {
            Some(wake) = wakes.next() => {
                match wake {
                    Wake::Conn(id, gen, result) => {
                        // 每条流自己取连接自己收结果（建造锁去重）；后建的流从池子直接取现成的，不给同源补泵。
                        match result {
                            Ok(up) => {
                                if let Some(arc) = reg.find(id) {
                                    if arc.lock().unwrap().gen == gen {
                                        send_span(&arc, &ledger, &mut wakes, up);
                                    }
                                }
                            }
                            Err(e) => {
                                (log)(&format!("[下载器] 建连失败: {e}"));
                                if let Some(arc) = reg.find(id) {
                                    retry_span(&mut ledger, &mut reg, &arc, &mut wakes,
                                        id, &log);
                                }
                            }
                        }
                    }
                    Wake::Sent(id, gen, result) => {
                        let Some(arc) = reg.find(id) else {
                            continue;
                        };
                        if arc.lock().unwrap().gen != gen {
                            continue;
                        }
                        match result {
                            Ok(resp) => {
                                let status = resp.status();
                                if status != http::StatusCode::PARTIAL_CONTENT {
                                    // 跳转：作废这条通道连同爬坡，只留 Location 让机器人重拨重跑那片。
                                    // 直连、镜像一视同仁；不再限同 host/子域——镜像跳 CDN 也要能活。
                                    let loc = resp.headers().get(http::header::LOCATION)
                                        .and_then(|v| v.to_str().ok()).map(str::to_string);
                                    let hops = arc.lock().unwrap().reconnects;
                                    let jumped = if status.is_redirection() && hops < 3 {
                                        loc.and_then(|loc| {
                                            let (cur_url, cur_host) = {
                                                let g = arc.lock().unwrap();
                                                (g.url.clone(), g.dial_host.clone())
                                            };
                                            let new_url = resolve_location(&cur_url, &loc);
                                            let new_host = host_of(&new_url);
                                            if new_host.is_empty() {
                                                return None;
                                            }
                                            // 作废旧通道 + 爬坡；账本游标不动，重跑从游标续传。
                                            if let Some(pool) = DialPool::current() {
                                                pool.invalidate_host(&cur_host);
                                            }
                                            {
                                                let mut g = arc.lock().unwrap();
                                                g.ttfb_ms = None; // 爬坡作废
                                                g.ever_out = false;
                                                g.url = new_url;
                                                g.dial_host = new_host.clone();
                                                g.reconnects += 1;
                                                (log)(&format!("[下载器] {} 跳转 {} (第 {} 跳), 重拨重跑",
                                                    g.label, new_host, g.reconnects));
                                            }
                                            Some(new_host)
                                        })
                                    } else { None };
                                    if let Some(new_host) = jumped {
                                        redial_span(id, gen, &new_host, &mut wakes, log);
                                    } else {
                                        fail_span(&mut ledger, &mut reg, id,
                                            &format!("期望 206 实得 {status}"), &log);
                                    }
                                } else if let Some(arc) = reg.find(id) {
                                    arc.lock().unwrap().body = Some(resp.into_body());
                                    register_frame(&arc, &mut wakes);
                                }
                            }
                            Err(e) => {
                                if let Some(arc) = reg.find(id) {
                                    let label = arc.lock().unwrap().label.clone();
                                    (log)(&format!("[下载器] {label} 起跑开流失败: {e}"));
                                    // 开流失败只弃这条流、不摘池连接：同一连接上其他流照用。
                                    retry_span(&mut ledger, &mut reg, &arc, &mut wakes,
                                        id, &log);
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
                dispatch_idle(&mut ledger, &mut reg, &mut wakes, max_chans, log);
            }
            _ = ticker.tick() => {
                // 中途取消：置位即停——清分片缓存、状态置已取消（与失败同款留着可见）。
                if cancelled() {
                    let _ = std::fs::remove_dir_all(cache::cache_dir());
                    DialPool::clear_current();
                    set_status(|s| {
                        s.running = false;
                        s.stage = "已取消".to_string();
                    });
                    return Ok(());
                }
                let done = ledger.done();
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    // 按来源渲染：镜像列表稳定，一个镜像一行不重复；条目数不外显。
                    s.channels = source_infos(&reg);
                });
                reap_stalled(&mut ledger, &mut reg, log);
                if ledger.is_complete() {
                    break;
                }
                if done > last_done {
                    last_done = done;
                    no_progress_rounds = 0;
                } else {
                    no_progress_rounds += 1;
                    if no_progress_rounds >= NO_PROGRESS_ROUNDS {
                        DialPool::clear_current();
                        return Err(format!(
                            "长时间无进展（{} 轮约 {} 秒落盘停在 {}B）",
                            no_progress_rounds, no_progress_rounds / 2, done
                        ));
                    }
                }
                // 段失败留下的无主尾巴交给空闲通道重派（跑通必需，非测速修正）。
                dispatch_idle(&mut ledger, &mut reg, &mut wakes, max_chans, log);
            }
        }
    }

    // ⑦ 收尾：合并前校验，缺口/重叠/总长不符在动目标文件前精确报错，不写半个坏文件。
    let written = cache::merge(&full_path, total)?;
    DialPool::clear_current();
    // 拼装成功即清分片缓存，垃圾不隔夜（失败路径保留分片供排障）。
    let _ = std::fs::remove_dir_all(cache::cache_dir());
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

/// 零字节停滞回收：段仍被持有、但这条流从起跑起一个字节都没写，
/// 到点就弃段把尾巴放回账本；下一拍 dispatch_idle 交给真正在吐数据的镜像。
/// 只查零字节——慢源有产出就等它，不误伤。
fn reap_stalled(ledger: &mut Ledger, reg: &mut Registry, log: &LogFn) {
    let limit = Duration::from_secs(STALL_SECS);
    let stalled: Vec<u32> = reg
        .all()
        .into_iter()
        .filter(|arc| {
            let g = arc.lock().unwrap();
            // 起跑后整个宽限期内一个字节都没写就回收重派——含还在等响应头的流（body=None 也会僵住）。
            // 宽限 15s 已覆盖探测成功的慢镜像起跑响应头耗时，不会误杀；真慢源靠重派照样补完。
            g.written == 0 && g.span_t0.elapsed() >= limit
        })
        .map(|arc| arc.lock().unwrap().id)
        .collect();
    for id in stalled {
        if let Some((_, arc)) = reg.find_src(id) {
            let g = arc.lock().unwrap();
            (log)(&format!(
                "[下载器] {} 零字节停滞: url={} host={} 有响应={} 失败={} 重连={} 历时={}s",
                g.label, g.url, g.dial_host, g.body.is_some(), g.failures, g.reconnects,
                g.span_t0.elapsed().as_secs()
            ));
        }
        fail_span(ledger, reg, id, "零字节停滞重派", log);
    }
}

/// 有空闲通道 + 无主块 → 按 ect 公式派。
fn dispatch_idle(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    k: usize,
    log: &LogFn,
) {
    while let Some((start, end, _cursor)) = ledger.largest_unowned() {
        if !dispatch_tail(ledger, reg, wakes, Tail { start, end }, k, log) {
            break;
        }
    }
}

/// 派发尾巴：按统一 ect 选排队（在跑的流）或开新流来接；空闲流无在途归入排队类，
/// 排队赢不直接指派（无段的流随时消失），尾巴留账本等下轮。
fn dispatch_tail(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    tail: Tail,
    k: usize,
    log: &LogFn,
) -> bool {
    if !ledger.spans().iter().any(|s| s.start == tail.start)
        && !ledger.insert_unowned(tail.start, tail.end)
    {
        (log)(&format!("[下载器] 拒绝重叠尾巴 [{}, {})", tail.start, tail.end));
        return false;
    }
    // 守卫已保证段在册（原有或刚插入），找不到 = 调度逻辑被改坏，快速失败。
    let s = ledger
        .spans()
        .iter()
        .find(|s| s.start == tail.start)
        .expect("尾巴段必在账本");
    let (start, end, cursor) = (s.start, s.end, s.cursor);
    let piece = end - cursor;
    // 排队候选：在跑的流；无段的流（请求已结束）随时消失，不作候选。
    let mut queue: Vec<(f64, u64, u64)> = Vec::new();
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        let rate = g.rate();
        if rate <= 0.0 {
            continue;
        }
        if let Some((_hs, he, hc)) = ledger.holder_span(g.id) {
            queue.push((rate, he - hc, reg.sources[g.src].ramp_ms));
        }
    }
    // 开新流候选：估速=该源人均产出，本轮已建 n 条按÷(1+n) 递减防堆叠；连续失败超限不参选；开流零握手成本。
    let build: Vec<(usize, f64, u64)> = reg
        .sources
        .iter()
        .enumerate()
        .filter(|(_si, s)| s.fail_count < drive::MAX_FAILURES)
        .filter_map(|(si, s)| {
            let mut sum = 0.0f64;
            let mut n = 0u64;
            for c in &s.chans {
                let r = c.lock().unwrap().rate();
                if r > 0.0 {
                    sum += r;
                    n += 1;
                }
            }
            let est = if n > 0 { sum / n as f64 } else { s.last_rate };
            (est > 0.0).then(|| {
                let est = est / (1 + s.built_round) as f64;
                (si, est, s.ramp_ms)
            })
        })
        .collect();
    match plan_dispatch(piece, &queue, &build) {
        Some(si) if reg.len() < k => {
            reg.sources[si].built_round += 1;
            let id = spawn_chan(reg, si);
            if ledger.assign(start, id) {
                if start_span(ledger, reg, id, start).is_err() {
                    // 开分片失败：段退回无主、通道回收（同指派失败分支）。
                    ledger.release(id);
                    reg.kill(id);
                    return false;
                }
                if let Some(arc) = reg.find(id) {
                    pump_span(&arc, wakes, log);
                }
                true
            } else {
                reg.kill(id);
                false
            }
        }
        // 排队赢/无候选 或指派失败：尾巴留账本不动——在跑的流完成后的同一唤醒里自然接走。
        _ => {
            // 死巷留痕：没有任何在跑的流、也开不出新流——这根尾巴永远派不出去。
            if queue.is_empty() && build.is_empty() && reg.all().is_empty() {
                dead_end_note(log, start, end, reg);
            }
            false
        }
    }
}

/// 死巷留痕（按内容去重，同一状态只报一次）：谁在干活、谁能开流、各源估速——排障用。
fn dead_end_note(log: &LogFn, start: u64, end: u64, reg: &Registry) {
    static LAST: Mutex<Option<String>> = Mutex::new(None);
    let rows: Vec<String> = reg
        .sources
        .iter()
        .map(|s| {
            format!(
                "{}(est {}K/s,败{},在传{})",
                s.label,
                (s.last_rate / 1024.0) as u64,
                s.fail_count,
                s.chans.len()
            )
        })
        .collect();
    let msg = format!("[下载器] 尾巴 [{start},{end}) 无源可派: {}", rows.join(" | "));
    let mut last = LAST.lock().unwrap();
    if last.as_deref() == Some(msg.as_str()) {
        return;
    }
    (log)(&msg);
    *last = Some(msg);
}

/// 给通道指派一段：打开分片文件、游标对齐磁盘、重置测速记账；打开失败上抛。
fn start_span(ledger: &mut Ledger, reg: &Registry, id: u32, start: u64) -> Result<(), String> {
    let Some(arc) = reg.find(id) else { return Ok(()) };
    let (f, have) =
        cache::open_part_append(start).map_err(|e| format!("分片文件打开失败: {e}"))?;
    // 游标一次对齐到磁盘已有长度：从此账本是唯一真值，通道不存区间。
    ledger.resume(id, start, have);
    let mut g = arc.lock().unwrap();
    g.gen += 1;
    g.given_at = Some(Instant::now());
    g.span_t0 = Instant::now();
    g.ttfb_ms = None;
    g.ever_out = false;
    g.zero_streak = 0;
    g.last_pos = start + have;
    g.failures = 0;
    g.reconnects = 0;
    g.body = None;
    g.file = Some(f);
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests_new;
