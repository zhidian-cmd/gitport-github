//! 独立下载器：多来源 h1.1 编排——每来源初始一条探路通道，按响应头分流：
//! 206 分段（起步按通道数均分、之后 ECT 派发器给空闲/忙碌通道派片或按需新建通道），
//! 200 单源流式写到底。每通道常驻连接复用、待机接下一片；meter 时间轴驱动的自适应
//! 警报，异常来源下架、未完成片回队由派发器重新指派。

pub(crate) mod cache;
pub(crate) mod meter;
pub(crate) mod probe;
pub(crate) mod worker;

use crate::server::upstream::{self};
use crate::util::LogFn;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 显示采样周期：速度与进度按这个节奏刷新。
const UI_TICK: Duration = Duration::from_millis(100);
/// 单请求响应头预算。
pub(crate) const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// K 缺省自动时的硬上限（settings.downloadThreads 可压到 ≤32）。
pub(crate) const MAX_K: usize = 32;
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

/// 取消标志：主循环巡检拍认领，置位即停并清缓存（流式循环只看任务表取消状态）。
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
    tokio::spawn(async move {
        let result = worker::run(&url, &path, &log).await;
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

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests_new;