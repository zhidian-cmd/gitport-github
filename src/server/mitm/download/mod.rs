//! 独立下载器：不挂代理、不转发浏览器 Range。连接归池子按来源共享，流用完即弃；
//! 起步均分 → 修正切尾 → 扩容，共用 ect=(在途+待派)÷速度+爬坡；段的边界与游标只在账本存一份，
//! 主循环独占读帧/写盘/记账，磁盘长度 == 账本游标恒成立。

pub(crate) mod cache;
pub(crate) mod channel;
pub(crate) mod drive;
pub(crate) mod first_win;
pub(crate) mod ledger;
pub(crate) mod probe;
pub(crate) mod schedule;

use crate::pool::ledger::H2Upstream;
use crate::server::upstream::{self};
use crate::util::LogFn;
use channel::{Factory, Registry, spawn_chan};
use drive::{
    Wake, WakeFuture, fail_span, on_frame, pump_span, register_frame, retry_span, send_span,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use ledger::{Ledger, Tail};
use schedule::{plan_cuts, plan_dispatch, deal_spans};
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
/// 自动 K 的最小摊粒：每 64KB 最多一条通道（小文件不多开）。
const INITIAL_PIECE: u64 = 64 * 1024;
/// 长时间零进展判失败（120 轮 × 0.5s = 60s）。
const NO_PROGRESS_ROUNDS: u32 = 120;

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

/// run() 存活期间挂着采样任务，任何 return 都随 Drop 掐掉，跨任务不残留。
/// UI 进度采样与首包胜出共用同一份守卫与循环。
pub(crate) struct SamplerGuard(tokio::task::JoinHandle<()>);
impl Drop for SamplerGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 速度采样（与首包胜出同口径）：100ms 一拍读 TOTAL_DONE，
/// 速度 = 相邻两拍差值 ÷ 实际经过时间；每拍回调 (速度, 当前字节)。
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

/// 来源级状态快照：一个镜像一行。done = 该源已清账条目的累计 + 在传条目的实时累计；
/// alive = 该源还有数据在传。镜像列表稳定，UI 不跳。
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

/// 下载器的 Range 惯例：to 为开区间端点；转含端后走统一构造器。
/// 全部 Range 请求（续传/探测/首包胜出/0-0 探路）由此一处出。
pub(crate) fn range_req(
    url: &str,
    from: u64,
    to: u64,
) -> Result<hyper::Request<upstream::BoxBody>, String> {
    upstream::get_range(url, from, to.saturating_sub(1), std::iter::empty())
}

/// 下载器与首包胜出共用来源清单+探路：镜像注册表（on/未标红）→ 直连跟跳
/// （github.com release → release-assets，不跟跳只会拿到 302）→ 每源并发向池子
/// 要一条通道（表内/表外统一入口）。返回 (基础label, url, dial_host, 连接)。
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

/// 跟跳只许同 host 或它的子域，防镜像把请求带到任意域。
fn follow_allowed(base: &str, new: &str) -> bool {
    new == base || new.ends_with(&format!(".{base}"))
}

/// 直连地址先跟跳一次到最终地址（github.com release 会 302 到 release-assets，
/// 通道若死守 github.com 只会拿到 302）。镜像若也 3xx 则视为该来源不可用，不在这里处理。
async fn resolve_final(url: &str, log: &LogFn) -> String {
    let mut cur = url.to_string();
    // 同 host 跳转复用同一条池通道；换 host 或首次才取。
    let mut conn: Option<(String, H2Upstream)> = None;
    for _ in 0..6 {
        let host = host_of(&cur);
        if conn.as_ref().map(|(h, _)| h != &host).unwrap_or(true) {
            // 换 host：先放掉旧通道，再按新 host 取。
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

/// 保存路径按文件夹处理：建好文件夹，拼上给的名字。
/// 同名已存在时自动加 ` (n)` 后缀，绝不静默覆盖用户已有文件。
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

/// 从 Content-Disposition 的 filename 取服务器给的名字；没有就 None。
/// 只留最后一段、过滤斜杠反斜杠，防镜像塞路径。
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

/// 分流唯一判据：codeload 的压缩包不认 Range，走首包胜出；其余（release）走分段。
/// 规则只写在这一处，别散到总机或下载器内部各处。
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
            run(&url, &path, &log).await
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
    // 独立显示采样：任务诞生的第一毫秒即启动——探测期如实显示 0（状态行"探测
    // 大小"在说这件事），首字节落地速度立即爬升。100ms 一拍，速度 = 相邻两拍
    // 差值 ÷ 实际经过时间，与首包胜出同口径，不再被开头探测等待摊薄。
    // 跟调度 tick 解耦；run() 任何 return 随 Drop 掐掉。
    let _ui = spawn_speed_sampler(|speed, now| {
        set_status(|s| {
            s.speed = speed;
            s.done = now;
            if s.total > 0 {
                s.percent = now as f64 / s.total as f64 * 100.0;
            }
        });
    });
    // ① 来源清单 + 探路（镜像注册表 + 直连跟跳，各源并发要通道）。
    let connects = collect_sources(url, true, true, log).await;
    struct Built {
        label: String,
        dial_host: String,
        url: String,
        /// 池通道（探测与起步共用；连接本体归池子管）。
        up: H2Upstream,
    }
    let mut built: Vec<Built> = Vec::new();
    for (host, murl, dial_host, up) in connects {
        match up {
            Ok(up) => {
                let label = if host == "直连" {
                    format!("直连 {}", up.ip)
                } else {
                    host.clone()
                };
                built.push(Built {
                    label,
                    dial_host,
                    url: murl,
                    up,
                });
            }
            Err(e) => (log)(&format!("[探路] {host} 建连失败: {e}")),
        }
    }
    if built.is_empty() {
        return Err("没有来源建连成功".to_string());
    }
    // 探测流去抢首字节（池通道上开流）；探测完连接留在池子里继续服务。
    let probe_chans: Vec<(u32, H2Upstream, String)> = built
        .iter()
        .enumerate()
        .map(|(i, b)| (i as u32, b.up.clone(), b.url.clone()))
        .collect();

    // 并发探测：任一来源首帧先到，就用它的响应头拿总大小与首片；
    // 起步通道的连接探路期已备好，拿到总大小即刻发车。
    let probe_out = probe::first_head(probe_chans, log).await?;
    // 探测期取消：主循环还没起，此处认领标志就地收尾。
    if cancelled() {
        let _ = std::fs::remove_dir_all(cache::cache_dir());
        set_status(|s| {
            s.running = false;
            s.stage = "已取消".to_string();
        });
        return Ok(());
    }
    let total = probe_out.total;
    let head = probe_out.head;
    let first_src = probe_out.first_src as usize;

    // ② 目标 + 缓存 + 首片 + 账本。
    let full_path = target_path(path, url)?;
    cache::reset()?;
    (log)(&format!("[下载器] 落盘: {}", full_path.display()));
    std::fs::write(cache::part_path(0), &head).map_err(|e| format!("写首片失败: {e}"))?;
    TOTAL_DONE.store(head.len() as u64, Ordering::Relaxed);
    let mut ledger = Ledger::new(head.len() as u64, total);

    // ③ 起步均分：每个活源一段，起步不看线程数——活着的镜像闲置就是浪费速度。
    let by_size = (total / INITIAL_PIECE).max(1) as usize; // 仅 K=0 自动档时当扩容天花板
    let k = crate::settings::download_threads() as usize;
    let max_chans = if k > 0 { k.min(MAX_K) } else { by_size.min(MAX_K) };
    // 段与来源按天然顺序对齐——首响应者与源快慢无关。
    let n0 = built.len();
    ledger.seed(deal_spans(head.len() as u64, total, n0 as u32));
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 起步均分 {} 段",
        head.len(),
        ledger.spans().len()
    ));

    // ④ 建来源工厂字典，写入大字典 Registry（连接本体归池子，工厂只管自己的流）。
    let factories: Vec<Factory> = built
        .into_iter()
        .enumerate()
        .map(|(i, b)| Factory {
            label: b.label,
            dial_host: b.dial_host,
            url: b.url,
            built_round: 0,
            ramp_ms: if i == first_src { probe_out.ttfb_ms } else { 0 },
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
    let mut wakes: FuturesUnordered<WakeFuture> = FuturesUnordered::new();
    for (si, (start, _end)) in initial.iter().enumerate() {
        // 工厂主连接探路期已备好：起步通道克隆发送句柄即开流，零等待零重拨。
        let id = spawn_chan(&mut reg, si);
        if si == first_src {
            (log)(&format!("[下载器] 首片 {}B 已入账（不进速度采样）", head.len()));
        }
        assert!(ledger.assign(*start, id), "起步指派失败");
        start_span(&mut ledger, &mut reg, id, *start)?;
        let gen = reg.find(id).unwrap().lock().unwrap().gen;
        schedule_sample(id, gen, &mut wakes);
    }
    // 给每条有段的流发首个 Range 请求（host 交给池子 channel_for 现取连接开流）。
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

    // ⑤ 主循环：读帧 → 写盘 + 记账（同步）；tick → 调度 + 算速。
    let t0_run = Instant::now();
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
// 修正只跑一次：起跑闸门过线后的第一拍执行，之后不再反复切（反复切是碎段循环的源头）。
let mut rebalanced = false;
// 修正落定时刻：扩容在修正后 1s 才开——让切尾派发先稳定成一拍样本再决策。
let mut corrected_at: Option<Instant> = None;
    loop {
        tokio::select! {
            Some(wake) = wakes.next() => {
                match wake {
                    Wake::Conn(id, gen, result) => {
                        // 连接回来直接用：每条流自己发起取连接、自己收结果（建造锁去重），
                        // 不再挂到流上、也不必给同源补泵——后建的流从池子直接取现成的。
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
                                        // 跟跳后 URL/dial_host 已更新：照常把新 host 交给池子取连接重发。
                                        pump_span(&arc, &mut wakes, log);
                                    } else {
                                        fail_span(&mut ledger, &mut reg, id,
                                            &format!("期望 206 实得 {status}"), &log);
                                    }
                                } else if let Some(arc) = reg.find(id) {
                                    arc.lock().unwrap().body = Some(resp.into_body());
                                    register_frame(&arc, &mut wakes);
                                }
                            }
                            Err(_e) => {
                                if let Some(arc) = reg.find(id) {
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
                    Wake::Sample(id, gen) => {
                        // 该流的独立测速定时器到点：只在代次仍对时算这一条，算完续挂下一拍。
                        let still = reg
                            .find(id)
                            .map(|a| a.lock().unwrap().gen == gen)
                            .unwrap_or(false);
                        if still && sample_one(id, &mut reg, &mut ledger, &log) {
                            schedule_sample(id, gen, &mut wakes);
                        }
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
                    set_status(|s| {
                        s.running = false;
                        s.stage = "已取消".to_string();
                    });
                    return Ok(());
                }
                let done = ledger.done();
                // 测速已下放到每条流自己的定时器（Wake::Sample），这里只做调度与巡检。
                // 首字节静默回收：不受起跑闸门限制——它是闸门的兜底回收者。
                reclaim_silent(&mut ledger, &mut reg, &log);
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
                    // 按来源渲染：镜像列表稳定，一个镜像一行不重复；条目数不外显。
                    s.channels = source_infos(&reg);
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
                            no_progress_rounds, no_progress_rounds / 2, done
                        ));
                    }
                }
                // 起跑闸门：爬坡期的速度是慢启动假象，不修；过线后修正跑一次即收工。
                // 上限 3s：拖过 3s 还没首字节的按僵尸论处，静默回收会收走它。
                let max_ttfb = reg
                    .all()
                    .iter()
                    .filter_map(|a| a.lock().unwrap().ttfb_ms)
                    .max()
                    .unwrap_or(0);
                let gate_ms = 1500u64 + max_ttfb.min(3000);
                if !rebalanced && t0_run.elapsed().as_millis() as u64 >= gate_ms {
                    // 规则① 修正：切尾（账本缩段即全部，不碰文件）——整个任务只修这一次。
                    rebalance(&mut ledger, &mut reg, &mut wakes, max_chans, log);
                    rebalanced = true;
                    corrected_at = Some(Instant::now());
                }
                // 规则② 扩容：修正落定 1s 后才开（让切尾派发先稳定成一拍样本），循环切最臃肿补满 K。
                if corrected_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(1))
                {
                    expand(&mut ledger, &mut reg, &mut wakes, max_chans, log);
                }
                // 派发兜底：唤醒事件驱动之外，巡检拍也派一次——回收/冻结留下的无主尾巴，
                // 若此时已无在跑流，就再不会有唤醒来派它。
                dispatch_idle(&mut ledger, &mut reg, &mut wakes, max_chans, log);
            }
        }
    }

    // ⑥ 收尾：账本清零、所有 pending 已结清，直接校验合并（缺口/重叠/总长
    // 不符在动目标文件前精确报错，不写半个坏文件）。
    let written = cache::merge(&full_path, total)?;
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

/// 首字节静默回收：持段但迟迟不吐首字节的通道，段交回账本、通道移除。
/// 零速冻结管"吐过之后"，僵尸判定管"断流之后"，这里管"从头到尾没吭声"。
/// 宽限 = max(2s, 2×(拨号+爬坡))——覆盖慢拨号+慢首包；反复沉默的源由
/// fail_count 封印线自然淘汰。不受起跑闸门限制——它是闸门的兜底回收者。
fn reclaim_silent(ledger: &mut Ledger, reg: &mut Registry, log: &LogFn) {
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        if g.ttfb_ms.is_some() || ledger.holder_span(g.id).is_none() {
            continue; // 吐过首字节的归零速冻结管；没持段的不归它管
        }
        let Some(given) = g.given_at else { continue };
        let src = g.src;
        let grace_ms = (reg.sources[src].ramp_ms * 2).max(2000);
        if given.elapsed().as_millis() as u64 <= grace_ms {
            continue;
        }
        let id = g.id;
        drop(g);
        // 一行说清：谁、为什么、宽限多久——不再额外打一条无主的"回收段"。
        fail_span(ledger, reg, id, &format!("首字节超时(宽限 {grace_ms}ms)"), log);
    }
}

/// 规则① 切尾：账本缩段即全部——文件不动（帧按新终点自停），
/// 通道无段状态可改，磁盘长度 == 账本游标不被破坏。
fn rebalance(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    k: usize,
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
                    ramp_ms: reg.sources[g.src].ramp_ms,
                });
            }
        }
    }
    // 修正判据 min_ect+0.8：锚定实测 ect 最小值，不碰总剩余（无主尾巴撑不空转）。
    for (id, cut) in plan_cuts(&cands) {
        let Some(arc) = reg.find(id) else { continue };
        let tail = ledger.shrink(id, cut);
        if tail.len() == 0 {
            continue;
        }
        let label = arc.lock().unwrap().label.clone();
        dispatch_tail(ledger, reg, wakes, tail, k, log);
        (log)(&format!("[下载器] {label} 切尾 → [{}, {})", tail.start, tail.end));
    }
}

/// 规则② 扩容：在传条目数不满 K 就继续切。
/// reg.len() = 各来源在传条目总数。条目 = 一段数据在传期间的记账记录，数据传完
/// 条目即清——所以它就是"当前同时在传几段"，不是历史累计开过的数量。
/// 每轮找剩余÷速度最大的持段条目；剩余 > 全场最小地板×2.0 才切——切量按修正期同款
/// 公式（对齐全场最小 ect），不机械对半（地板 = 爬坡×速度，全场取最小，防碎切）。
/// 尾巴走两路派发：开新流赢=新条目拿尾巴（继续循环），排队赢=尾巴留账本、本轮收工
/// （不再制造没人接的尾巴）。每轮重算最大者，捐赠条目被切半后自动退位。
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
    // 防堆叠计数本轮清零：估速按 人均÷(1+本轮已建数) 递减，只约束这一轮。
    for s in &mut reg.sources {
        s.built_round = 0;
    }
    // 全场最小地板：有速度且持段的流里取最小（速度本拍内不变，算一次）。
    let mut min_accept: Option<u64> = None;
    for arc in reg.all() {
        let (id, rate, src) = {
            let g = arc.lock().unwrap();
            (g.id, g.rate(), g.src)
        };
        if rate <= 0.0 || ledger.holder_span(id).is_none() {
            continue;
        }
        let floor = schedule::expand_min_remain(reg.sources[src].ramp_ms, rate);
        min_accept = Some(min_accept.map_or(floor, |m: u64| m.min(floor)));
    }
    let Some(min_accept) = min_accept else { return };
    while reg.len() < k {
        // 每轮重新快照：捐赠通道被切尾、空闲通道接了尾巴，最大者会变。
        let mut holders: Vec<(u32, f64, u64, u64)> = Vec::new(); // (id, 速度, 剩余, 爬坡ms)
        for arc in reg.all() {
            let g = arc.lock().unwrap();
            let rate = g.rate();
            if rate <= 0.0 {
                continue; // 没速度样本不参选——不用假速度
            }
            if let Some((_start, end, cursor)) = ledger.holder_span(g.id) {
                holders.push((g.id, rate, end - cursor, reg.sources[g.src].ramp_ms));
            }
        }
        if holders.is_empty() {
            break;
        }
        // 切尾按修正期同款公式：对齐全场最小 ect——捐赠者留下 min_ect 的产出，
        // 尾巴 = (自身ect−最小ect)×速度 交派发器；最大者（剩余÷速度）先挨刀。
        let min_ect = holders
            .iter()
            .map(|&(_, rate, remain, ramp)| remain as f64 / rate + ramp as f64 / 1000.0)
            .fold(f64::INFINITY, f64::min);
        let Some(&(id, rate, _remain, ramp)) = holders
            .iter()
            .max_by(|a, b| {
                let ea = a.2 as f64 / a.1;
                let eb = b.2 as f64 / b.1;
                ea.total_cmp(&eb)
            })
        else {
            break;
        };
        let Some((_start, end, cursor)) = ledger.holder_span(id) else { break };
        let remain = end - cursor;
        if (remain as f64) <= min_accept as f64 * 2.0 {
            break; // 剩余不值一刀了
        }
        // 切尾 = (自身ect−最小ect)×速度：捐赠者留下 min_ect 的产出，全场向最快完工时刻对齐。
        let produce_secs = (min_ect - ramp as f64 / 1000.0).max(0.0);
        let cut_end = cursor + (produce_secs * rate) as u64;
        let tail = ledger.shrink(id, cut_end);
        if tail.len() == 0 {
            break;
        }
        // 建连赢=新通道拿尾巴（继续切下一刀）；空闲赢=给空闲（继续）；
        // 排队赢=尾巴留账本，停（本轮收工）。
        if !dispatch_tail(ledger, reg, wakes, tail, k, log) {
            break;
        }
    }
}

/// 派发尾巴：插回账本，按统一 ect 选排队（在跑的流）或开新流来接。
/// 空闲流不单列——它无在途，ect 退化成 待派÷该流速度+爬坡，归到排队类；
/// 但排队赢了不直接指派（无段的流随请求结束已消失），尾巴留账本等下轮。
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
    // 排队候选：在跑的流 ect=(待派+在途)÷该流速度+爬坡。无段的流（请求已结束）
    // 不作为候选——它随时消失，留着只会选中一个马上不在的对象。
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
    // 开新流候选：估速 = 该来源每条流的平均产出（合计速度÷有样本流数），
    // 防堆叠：本轮已建 n 条 → 估速按人均÷(1+n) 递减；连续失败超限的源不参选。
    // 零拨号：连接归池子现成，开流不付握手成本。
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
                    let gen = arc.lock().unwrap().gen;
                    schedule_sample(id, gen, wakes);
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

/// 给通道指派一段：打开分片文件、游标对齐磁盘、重置测速记账。
/// 打开失败上抛（说得清的错，不再重试同一次 IO 后 unwrap 恐慌）。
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

/// 给一条流挂测速定时器：每 500ms 到点发 Sample(id, gen)，主循环只算这一条。
/// 数据传完条目即清（find 不到）或换了段（gen 变），到点由 Sample 臂自检不续挂。
fn schedule_sample(id: u32, gen: u64, wakes: &mut FuturesUnordered<WakeFuture>) {
    wakes.push(Box::pin(async move {
        tokio::time::sleep(TICK).await;
        Wake::Sample(id, gen)
    }));
}

/// 单条流采样：按账本游标差算速度、记 TTFB、判零速冻结（与主循环统一 tick 解耦）。
/// 返回该流是否还值得续挂定时器（活着且有段）。
fn sample_one(
    id: u32,
    reg: &mut Registry,
    ledger: &mut Ledger,
    log: &LogFn,
) -> bool {
    let Some(arc) = reg.find(id) else { return false };
    let Some((_start, end, cursor)) = ledger.holder_span(id) else { return false };
    // 已传完：切尾把 end 降到游标之内后，收尾要等下一帧才触发，慢镜像的下一帧可能几秒后才来——
    // 期间零产出会被三击冤杀（余量 0B 冻结），再被冻结清零放逐出派发候选。
    // 游标到段尾即磁盘真相齐全，按正常完工结案（源级估速按真实速度结算）。
    if cursor >= end {
        ledger.complete_span(id);
        crate::server::mitm::download::channel::retire_chan(reg, id);
        return false;
    }
    // 单锁采全量：游标差 → 连击计数。速度不在这里算（rate() 直接读账本真值 written）。
    let new_streak = {
        let mut g = arc.lock().unwrap();
        let delta = cursor.saturating_sub(g.last_pos);
        g.last_pos = cursor;
        let s = if g.ever_out && delta == 0 { g.zero_streak + 1 } else { 0 };
        g.zero_streak = s;
        s
    };
    // 三击协议：零速第 1、2 拍只警告（网络打嗝不动作，中途回字节清零重计），
    // 第 3 拍（连续 1.5s 零字节）冻结重派。
    if new_streak == 1 || new_streak == 2 {
        let label = arc.lock().unwrap().label.clone();
        (log)(&format!("[下载器] {label} 零速(第 {new_streak} 次)"));
        return true; // 再观察一拍
    }
    if new_streak >= 3 {
        // 零速三击：余量交回账本重派，文件句柄与在传数据一并弃。
        // 连接归池子不动（连接健康），同源其他条目照用。
        // 用 release 原样退回整段余量：段不动、游标保留，下一个持有者从游标续传。
        // 不能 shrink+complete+insert_unowned——游标=段起点时尾巴与残留零长段同起点，
        // insert_unowned 必拒且返回值被吞，整段字节从账本消失（压测三轮卡死 91.7% 的根因）。
        let remain = end - cursor;
        {
            let mut g = arc.lock().unwrap();
            g.file = None;
            g.body = None;
        }
        ledger.release(id);
        let si = reg.find_src(id).map(|(si, _)| si);
        crate::server::mitm::download::channel::retire_chan(reg, id);
        // 冻结源退出派发候选：源级估速清零（retire 会落非零稳态均值，必须在其后）。
        if let Some(si) = si {
            reg.sources[si].last_rate = 0.0;
        }
        let label = arc.lock().unwrap().label.clone();
        (log)(&format!("[下载器] {label} 零速三击: 余量 {remain}B 交回重派"));
        return false; // 段已了结，不再续测
    }
    true
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests_new;
