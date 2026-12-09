//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! ① 探路：每源建一条 h2 连接（工厂主连接），在其上开一条流发 128KB Range 抢
//!    首字节——这一步只拿总大小，不评源快慢，真实快慢由起步后实测速度说话；
//!    起步通道克隆主连接的发送句柄即零等待开流，拿到总大小即刻发车。
//! ② 三步模型：起步按来源数均分大段（测速可靠）→ 修正每 tick 跑（min_ect 锚定：
//!    全场最小 ect = 在途÷速度 取最小，豁免线 = 最小+0.8s，超线通道切到
//!    pos+豁免线×速度，尾巴交出）→ 扩容按 UI 线程数 K 循环补满：每轮找
//!    ect=在途÷速度 最大的通道对半切（剩余 > 全场最小可接受×2.4 才切），尾巴
//!    三方派发，建流赢就在工厂连接上开流拿尾巴（防堆叠：本轮已建 n 条估速按
//!    人均÷(1+n) 递减）。
//! ③ 派发公式（用户 ect）三方比：空闲 = 块÷速度+爬坡；建流候选再加拨号
//!    （工厂有活连接拨号记 0）；忙碌通道（排队）= (块+在途)÷速度，赢了不动作、
//!    尾巴留账本等它跑完自然接（隐式排队）。最小者胜；无实测速度的候选不参选。
//! ④ 事件溯源账本（ledger）：唯一的调度真值，段的起点/终点/游标全项目只此一份。
//!    通道不存段状态——每帧问账本要边界，写多少账本进多少；切尾/扩容只是账本里
//!    改一个数，不碰文件、不碰通道，重叠/零洞无从产生。
//! ⑤ 主循环独占读帧、写盘、记账——三者紧挨着同步完成，磁盘长度 == 账本游标恒成立。

pub(crate) mod cache;
pub(crate) mod channel;
pub(crate) mod drive;
pub(crate) mod ledger;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod schedule;

use crate::robot::h2_channel::H2Link;
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use channel::{Factory, Registry, SPEED_SERIES_LEN, first_byte_ttfb, sample_speed, spawn_chan};
use drive::{
    Wake, WakeFuture, fail_span, on_frame, pump_span, register_frame, retry_span, send_span,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hyper::client::conn::http2::SendRequest;
use ledger::{Ledger, Tail};
use schedule::{plan_cuts, plan_dispatch, deal_spans, Assignee};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 巡检周期，也是速度采样周期。
const TICK: Duration = Duration::from_millis(500);
/// 显示采样周期：独立于调度 tick，速度与进度按这个节奏刷新。
const UI_TICK: Duration = Duration::from_millis(250);
/// 单请求响应头预算。
pub(crate) const HEAD_BUDGET: Duration = Duration::from_secs(20);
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

/// 总落盘字节（含首片）——恒等于账本 done，独立采样任务读它算速度与进度。
pub(crate) static TOTAL_DONE: AtomicU64 = AtomicU64::new(0);

/// run() 存活期间挂着显示采样任务，任何 return 都随 Drop 掐掉，跨任务不残留。
struct UiSampler(tokio::task::JoinHandle<()>);
impl Drop for UiSampler {
    fn drop(&mut self) {
        self.0.abort();
    }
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
    let mut conn: Option<(String, H2Link)> = None;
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
    // 新任务计数清零（上一任务的残留在此清掉，首片落盘后再写入真值）。
    TOTAL_DONE.store(0, Ordering::Relaxed);
    // 独立显示采样：任务诞生的第一毫秒即启动——探测期如实显示 0（状态行"探测
    // 大小"在说这件事），首字节落地速度立即爬升。250ms 一拍，速度 = 全程平均
    // （已落盘÷经过秒数，含探测耗时）；进度在总大小已知后才开始算。
    // 跟调度 tick 解耦；run() 任何 return 随 Drop 掐掉。
    let _ui = UiSampler(tokio::spawn(async move {
        let t0 = Instant::now();
        loop {
            tokio::time::sleep(UI_TICK).await;
            let now = TOTAL_DONE.load(Ordering::Relaxed);
            let speed = (now as f64 / t0.elapsed().as_secs_f64().max(0.25)) as u64;
            set_status(|s| {
                s.speed = speed;
                s.done = now;
                if s.total > 0 {
                    s.percent = now as f64 / s.total as f64 * 100.0;
                }
            });
        }
    }));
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

    // ① 工厂先建第一批连接（每源一条 h2：工厂主连接）。起步通道克隆它的发送
    // 句柄即零等待开流，建连全部压在探路期并行备好——首字节一到即刻发车。
    struct Built {
        label: String,
        dial_host: String,
        url: String,
        ip: String,
        dial_ms: u64,
        /// 工厂主连接（探测流与起步通道都在它上面开流）。
        link: H2Link,
    }
    // 各家并发建连：10 家里有几家超时时，不再串行叠加等待。
    let connects = futures_util::future::join_all(mirrors.iter().map(|(host, murl)| {
        let host = host.clone();
        let murl = murl.clone();
        let dial_host = host_of(&murl);
        let log = log.clone();
        async move {
            let link = probe::open_source(&dial_host, &log).await;
            (host, murl, dial_host, link)
        }
    }));
    let mut built: Vec<Built> = Vec::new();
    for (host, murl, dial_host, link) in connects.await {
        match link {
            Ok(link) => {
                let label = if host == "直连" {
                    format!("直连 {}", link.ip)
                } else {
                    host.clone()
                };
                built.push(Built {
                    label,
                    dial_host,
                    url: murl,
                    ip: link.ip.clone(),
                    dial_ms: link.dial_ms,
                    link,
                });
            }
            Err(e) => (log)(&format!("[探路] {host} 建连失败: {e}")),
        }
    }
    if built.is_empty() {
        return Err("没有来源建连成功".to_string());
    }
    // 元信息与连接分家：探测流去抢首字节（克隆发送句柄），连接留给工厂，元信息建工厂。
    let built_meta: Vec<(String, String, String, String, u64)> = built
        .iter()
        .map(|b| {
            (b.label.clone(), b.dial_host.clone(), b.url.clone(), b.ip.clone(), b.dial_ms)
        })
        .collect();
    let probe_chans: Vec<(u32, SendRequest<BoxBody>, String)> = built
        .iter()
        .enumerate()
        .map(|(i, b)| (i as u32, b.link.tx.clone(), b.url.clone()))
        .collect();

    // 并发探测：任一来源首帧先到，就用它的响应头拿总大小与首片；
    // 起步通道的连接探路期已备好，拿到总大小即刻发车。
    let probe_out = probe::first_head(probe_chans, log).await?;
    let total = probe_out.total;
    let head = probe_out.head;
    let first_src = probe_out.first_src as usize;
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
    TOTAL_DONE.store(head.len() as u64, Ordering::Relaxed);
    let mut ledger = Ledger::new(head.len() as u64, total);

    // ③ K 与起步均分：账本注入分段，每源通道直接指派（起步不派发，均分即可）。
    let by_size = (total / INITIAL_PIECE).max(1) as usize;
    let k = crate::settings::download_threads() as usize;
    let max_chans = if k > 0 { k.min(MAX_K) } else { by_size.min(MAX_K) };
    // 段与来源按天然顺序对齐，不额外重排——首响应者与源快慢无关。
    let order: Vec<usize> = (0..built_meta.len()).collect();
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

    // ④ 建来源工厂字典，写入大字典 Registry（工厂持有探路期的主连接）。
    let mut links: Vec<H2Link> = built.into_iter().map(|b| b.link).collect();
    links.reverse();
    let factories: Vec<Factory> = built_meta
        .iter()
        .enumerate()
        .map(|(i, (label, dial_host, url, ip, dial_ms))| Factory {
            label: label.clone(),
            dial_host: dial_host.clone(),
            url: url.clone(),
            ip: ip.clone(),
            dial_ms: *dial_ms,
            link: links.pop(),
            dialing: None,
            built_round: 0,
            ramp_ms: if i == first_src { probe_out.ttfb_ms } else { 0 },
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
    let mut wakes: FuturesUnordered<WakeFuture> = FuturesUnordered::new();
    for (j, (start, _end)) in initial.iter().enumerate() {
        let si = order[j];
        // 工厂主连接探路期已备好：起步通道克隆发送句柄即开流，零等待零重拨。
        let id = spawn_chan(&mut reg, si, log);
        if si == first_src {
            reg.find(id).unwrap().lock().unwrap().head_bytes = Some(head.len() as u64);
        }
        assert!(ledger.assign(*start, id), "起步指派失败");
        start_span(&mut ledger, &mut reg, id, *start);
    }
    if let Some(n0) = reg.find(0).and_then(|a| a.lock().unwrap().head_bytes) {
        (log)(&format!("[下载器] 首片 {n0}B 已入账（不进速度采样）"));
    }
    // 给每条有段的通道发首个 Range 请求（有工厂连接就克隆开流，没有才异步拨）。
    for arc in reg.all() {
        pump_span(&arc, &mut reg, &ledger, &mut wakes, log);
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
    let t0_run = Instant::now();
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut no_progress_rounds = 0u32;
    let mut last_done = 0u64;
    loop {
        tokio::select! {
            Some(wake) = wakes.next() => {
                match wake {
                    Wake::Conn(id, gen, src, result) => {
                        // 清拨号旗：只认拨号者自己的结果（防误清后到者的在途拨号）。
                        if src < reg.sources.len() && reg.sources[src].dialing == Some(id) {
                            reg.sources[src].dialing = None;
                        }
                        match result {
                            Ok(link) => {
                                if src >= reg.sources.len() {
                                    drop(link);
                                    continue;
                                }
                                // 连接进工厂（通道死了连接也是白赚的）；工厂已有活连接
                                // 时丢弃多余（极少：拨号者死后他人补拨撞车）。
                                if reg.sources[src].link.is_none() {
                                    reg.sources[src].link = Some(link);
                                } else {
                                    drop(link);
                                }
                                // 通道活着且代次对：克隆发流。
                                let alive = reg
                                    .find(id)
                                    .map(|a| a.lock().unwrap().gen == gen)
                                    .unwrap_or(false);
                                if alive {
                                    if let Some(arc) = reg.find(id) {
                                        arc.lock().unwrap().conn = Some(
                                            reg.sources[src].link.as_ref().unwrap().tx.clone(),
                                        );
                                        send_span(&arc, &ledger, &mut wakes);
                                    }
                                }
                                // 同源其他无流通道补泵（有活连接的克隆即开流）。
                                let to_pump: Vec<_> = reg
                                    .all()
                                    .into_iter()
                                    .filter(|a| {
                                        let g = a.lock().unwrap();
                                        g.src == src && g.conn.is_none()
                                    })
                                    .collect();
                                for a in to_pump {
                                    pump_span(&a, &mut reg, &ledger, &mut wakes, log);
                                }
                            }
                            Err(e) => {
                                (log)(&format!("[下载器] 建连失败: {e}"));
                                if let Some(arc) = reg.find(id) {
                                    retry_span(&mut ledger, &mut reg, &arc, &mut wakes,
                                        id, &log);
                                }
                                // 同源其他无流通道补泵（拨号者可能已死，活着的得有人接着拨）。
                                let to_pump: Vec<_> = reg
                                    .all()
                                    .into_iter()
                                    .filter(|a| {
                                        let g = a.lock().unwrap();
                                        g.src == src && g.conn.is_none()
                                    })
                                    .collect();
                                for a in to_pump {
                                    pump_span(&a, &mut reg, &ledger, &mut wakes, log);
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
                                        send_span(&arc, &ledger, &mut wakes);
                                    } else {
                                        fail_span(&mut ledger, &mut reg, id,
                                            &format!("期望 206 实得 {status}"), &log);
                                        let _ = conn;
                                    }
                                } else if let Some(arc) = reg.find(id) {
                                    arc.lock().unwrap().conn = Some(conn);
                                    arc.lock().unwrap().body = Some(resp.into_body());
                                    register_frame(&arc, &mut wakes);
                                }
                            }
                            Err(_e) => {
                                if let Some(arc) = reg.find(id) {
                                    // 开流失败可能意味着连接已死：连工厂活连接一并清
                                    // （活流不受影响；真死了下轮 pump 自然重拨）。
                                    let src = arc.lock().unwrap().src;
                                    if src < reg.sources.len() {
                                        reg.sources[src].link = None;
                                    }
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
                let done = ledger.done();
                // TTFB/零速：主循环按 TICK 间的账本游标差算；速度显示走 250ms 独立采样。
                sample_all(&mut reg, &mut ledger, &log);
                // 首字节静默回收：不受起跑闸门限制——它是闸门的兜底回收者。
                reclaim_silent(&mut ledger, &mut reg, &log);
                set_status(|s| {
                    s.done = done;
                    s.percent = if s.total > 0 { done as f64 / s.total as f64 * 100.0 } else { 0.0 };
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
                            no_progress_rounds, no_progress_rounds / 2, done
                        ));
                    }
                }
                // 起跑闸门：爬坡期的速度是慢启动假象，不修；过线后每拍永久修正。
                // 上限 3s：拖过 3s 还没首字节的按僵尸论处，静默回收会收走它。
                let max_ttfb = reg
                    .all()
                    .iter()
                    .filter_map(|a| a.lock().unwrap().ttfb_ms)
                    .max()
                    .unwrap_or(0);
                let gate_ms = 1500u64 + max_ttfb.min(3000);
                if t0_run.elapsed().as_millis() as u64 >= gate_ms {
                    // 规则① 修正：切尾（账本缩段即全部，不碰文件）。
                    rebalance(&mut ledger, &mut reg, &mut wakes, max_chans, log);
                }
                // 规则② 扩容：循环切最臃肿补满 K；不受闸门限制（等样本本来就是它的前置）。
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
        let grace_ms = ((reg.sources[src].dial_ms + reg.sources[src].ramp_ms) * 2).max(2000);
        if given.elapsed().as_millis() as u64 <= grace_ms {
            continue;
        }
        let id = g.id;
        drop(g);
        (log)(&format!("[下载器] 首字节迟迟未到（宽限 {}ms），回收段", grace_ms));
        fail_span(ledger, reg, id, "首字节超时", log);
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

/// 规则② 扩容：循环切最臃肿的通道补满到 K。
/// 每轮找 ect = 在途÷速度 最大的持段通道；剩余 > 全场最小可接受字节×2.4 才对半切
/// （最小可接受 = (拨号+爬坡)×速度，全场取最小——闸门故意放宽，防碎切即可）。
/// 尾巴走三方派发：建连赢=新通道拿尾巴（继续循环），空闲赢=给空闲（继续循环），
/// 忙碌排队赢=尾巴留账本、本轮收工（不再制造没人接的尾巴）。每轮重算最大者，
/// 捐赠通道被切半后自动退位。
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
    // 全场最小可接受字节：有速度且持段的通道里取最小地板（速度本拍内不变，算一次）。
    // 有效拨号 = 工厂有活连接记 0（开流零成本），没有才记实拨毫秒。
    let mut min_accept: Option<u64> = None;
    for arc in reg.all() {
        let (id, rate, src) = {
            let g = arc.lock().unwrap();
            (g.id, g.rate(), g.src)
        };
        if rate <= 0.0 || ledger.holder_span(id).is_none() {
            continue;
        }
        let dial = if reg.sources[src].link.is_some() { 0 } else { reg.sources[src].dial_ms };
        let floor = schedule::expand_min_remain(dial, reg.sources[src].ramp_ms, rate);
        min_accept = Some(min_accept.map_or(floor, |m: u64| m.min(floor)));
    }
    let Some(min_accept) = min_accept else { return };
    while reg.len() < k {
        // 每轮重新快照：捐赠通道被切半、空闲通道接了尾巴，最大者会变。
        let mut holders: Vec<(u32, f64, u64)> = Vec::new();
        for arc in reg.all() {
            let g = arc.lock().unwrap();
            let rate = g.rate();
            if rate <= 0.0 {
                continue; // 没速度样本不参选——不用假速度
            }
            if let Some((_start, end, cursor)) = ledger.holder_span(g.id) {
                holders.push((g.id, rate, end - cursor));
            }
        }
        // ect = 在途÷速度 最大者即为最臃肿，下一刀砍它。
        let Some((id, _rate, _remain)) = holders
            .into_iter()
            .max_by(|a, b| (a.2 as f64 / a.1).total_cmp(&(b.2 as f64 / b.1)))
        else {
            break;
        };
        let Some((_start, end, cursor)) = ledger.holder_span(id) else { break };
        let remain = end - cursor;
        if (remain as f64) <= min_accept as f64 * 2.4 {
            break; // 剩余不值一刀了
        }
        let mid = cursor + remain / 2;
        let tail = ledger.shrink(id, mid);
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

/// 派发尾巴：插回账本 + ect 选空闲通道，或让有实测速度的源建新通道来接。
fn dispatch_tail(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    tail: Tail,
    k: usize,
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
    let mut busy: Vec<(u32, f64, u64)> = Vec::new();
    for arc in reg.all() {
        let g = arc.lock().unwrap();
        let rate = g.rate();
        if rate <= 0.0 {
            continue;
        }
        match ledger.holder_span(g.id) {
            // 忙碌通道作为排队候选：ect = (块+在途)÷速度，爬坡已在途记 0。
            Some((_hs, he, hc)) => busy.push((g.id, rate, he - hc)),
            None => idle.push((g.id, rate, reg.sources[g.src].ramp_ms)),
        }
    }
    // 建流候选：估速 = 该源人均产出（有样本通道的合计速度÷通道数）——
    // 被节流的源人均塌陷自动失宠，连接按边际收益摊开，无需硬上限；
    // 防堆叠：本轮已建 n 条 → 估速按人均÷(1+n) 递减（第 2 条半价，慢源边际
    // 价值自然反超）；工厂有活连接拨号记 0（开流零成本）。连续失败超限的源不参选。
    let build: Vec<(usize, f64, u64, u64)> = reg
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
            (n > 0).then(|| {
                let est = sum / n as f64 / (1 + s.built_round) as f64;
                let dial = if s.link.is_some() { 0 } else { s.dial_ms };
                (si, est, s.ramp_ms, dial)
            })
        })
        .collect();
    match plan_dispatch(piece, &idle, &build, &busy) {
        Some(Assignee::Chan(id)) if ledger.assign(start, id) => {
            start_span(ledger, reg, id, start);
            if let Some(arc) = reg.find(id) {
                pump_span(&arc, reg, ledger, wakes, log);
            }
            true
        }
        Some(Assignee::Build(si)) if reg.len() < k => {
            reg.sources[si].built_round += 1;
            let id = spawn_chan(reg, si, log);
            if ledger.assign(start, id) {
                start_span(ledger, reg, id, start);
                if let Some(arc) = reg.find(id) {
                    pump_span(&arc, reg, ledger, wakes, log);
                }
                true
            } else {
                reg.kill(id);
                false
            }
        }
        // Queue 或指派失败：尾巴留账本不动——忙碌通道跑完的同一唤醒里自然接走。
        _ => false,
    }
}

/// 给通道指派一段：打开分片文件、游标对齐磁盘、重置测速记账。
fn start_span(ledger: &mut Ledger, reg: &Registry, id: u32, start: u64) {
    let Some(arc) = reg.find(id) else { return };
    let (f, have) = match cache::open_part_append(start) {
        Ok(v) => v,
        Err(_) => (cache::open_part_append(start).ok().map(|(f, _)| f).unwrap(), 0),
    };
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
}

/// 主循环每拍：按账本游标差采样各通道速度（供切尾/扩容/派发用）。
fn sample_all(reg: &Registry, ledger: &mut Ledger, log: &LogFn) {
    let now = Instant::now();
    for arc in reg.all() {
        let id = arc.lock().unwrap().id;
        // 无段在身（空闲/已冻结）不采样。
        let Some((_start, _end, cursor)) = ledger.holder_span(id) else { continue };
        let (delta, ttfb, given, ever, streak, speeds) = {
            let g = arc.lock().unwrap();
            (
                cursor.saturating_sub(g.last_pos),
                g.ttfb_ms,
                g.given_at,
                g.ever_out,
                g.zero_streak,
                g.speeds.clone(),
            )
        };
        let (t, first) = first_byte_ttfb(ttfb, delta, given, now);
        {
            let mut g = arc.lock().unwrap();
            g.ttfb_ms = t;
            if first {
                g.ever_out = true;
            }
            g.last_pos = cursor;
        }
        if t.is_some() {
            let (smooth, first_stall, new_streak) = sample_speed(&speeds, delta, ever, streak);
            let mut g = arc.lock().unwrap();
            g.speeds.push_back(smooth);
            while g.speeds.len() > SPEED_SERIES_LEN {
                g.speeds.pop_front();
            }
            g.zero_streak = new_streak;
            if first_stall {
                // 零速冻结：余量交回账本，文件句柄与连接一并弃
                // （半截响应的连接 hyper 复用不了，留着只会白重连一次）。
                let tail = ledger.shrink(id, cursor);
                g.file = None;
                g.body = None;
                g.conn = None;
                let label = g.label.clone();
                drop(g);
                ledger.complete_span(id);
                (log)(&format!("[下载器] {label} 零速冻结: 余量 {}B 交回", tail.len()));
                if tail.len() > 0 {
                    let _ = ledger.insert_unowned(tail.start, tail.end);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests_new;
