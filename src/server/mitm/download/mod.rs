//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! webui 给一个原始 URL 和本地保存路径，本模块：
//! ① 发 16KB 小片走直连探总大小（这片就是文件开头）；
//! ② 剩余字节按大小均分成片，平均分给每个镜像 + 一条直连；
//! ③ 满 3 秒按实测速度从断点重分剩余片（快的多领、慢的少领、零速掐断）；
//! ④ 各片按偏移写进目标文件，拼成完整文件。
//! merge.rs 是分片拼装纯工具（shard_fetch 也在用），本模块直接 seek 写偏移，
//! 各片区间互不重叠，无需拼装缓冲。

pub(crate) mod merge;

use crate::server::protocol::empty_body;
use crate::server::upstream::{self, BROWSER_UA};
use crate::util::LogFn;
use bytes::Bytes;
use http_body_util::BodyExt;
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// 探测片大小：发 16KB 小片探总大小，这片留作文件开头。
const PROBE_LEN: u64 = 16 * 1024;
/// 重分决策点：开场 3 秒后按实测速度重切剩余片。
const REGROUP_AFTER: Duration = Duration::from_secs(3);
/// 单片目标大小下限：保证片数够多，重分才有意义。
const CHUNK_MIN: u64 = 256 * 1024;
/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 单片体预算。
const BODY_BUDGET: Duration = Duration::from_secs(120);
/// 跟跳上限。
const MAX_REDIRECTS: usize = 6;

/// 单个通道的对外状态。
#[derive(Clone, Serialize)]
pub struct ChannelInfo {
    pub label: String,
    /// 已完成字节数（实测速度的分子）。
    pub done: u64,
    /// 是否还在干活。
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

/// 全局任务快照：同时只跑一个下载任务（webui 单次操作）。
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

/// URL 拼镜像：按注册表模板填占位符；无模板走前缀裸拼。
fn mirror_url(mirror: &str, template: &str, orig_url: &str) -> String {
    if template.is_empty() {
        return format!("{mirror}/{orig_url}");
    }
    let after_scheme = orig_url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(orig_url);
    let (_, path) = after_scheme.split_once('/').unwrap_or((after_scheme, ""));
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let owner = segs.first().copied().unwrap_or("");
    let repo = segs.get(1).copied().unwrap_or("");
    let reference = segs.get(2).copied().unwrap_or("");
    let path_rest = if segs.len() > 3 {
        segs[3..].join("/")
    } else {
        String::new()
    };
    template
        .replace("{mirror}", mirror)
        .replace("{url}", orig_url)
        .replace("{owner}", owner)
        .replace("{repo}", repo)
        .replace("{ref}", reference)
        .replace("{path}", &path_rest)
}

/// 301/302 相对 Location 解析成绝对 URL。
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

/// 片起点 / 终点：按 16KB 开头之后的偏移切。
fn chunk_start(i: usize, chunk: u64) -> u64 {
    PROBE_LEN + i as u64 * chunk
}
fn chunk_end(i: usize, chunk: u64, total: u64) -> u64 {
    chunk_start(i, chunk).saturating_add(chunk).min(total)
}

/// 发一个带 Range 的 GET，跟跳（最多 6 跳），返回 (数据, 总大小)。
/// via_pool=true 走路由表 h2 通道（github.com/release-assets 等受管域，系统 DNS 直连不通）；
/// via_pool=false 走镜像客户端（镜像域名不在路由表）。
async fn fetch_range(
    url: String,
    start: u64,
    end: u64,
    via_pool: bool,
    log: &LogFn,
) -> Result<(Bytes, u64), String> {
    let client = if via_pool {
        None
    } else {
        Some(upstream::mirror_client(log))
    };
    let mut cur = url;
    for _ in 0..MAX_REDIRECTS {
        let req = hyper::Request::builder()
            .method(http::Method::GET)
            .uri(&cur)
            .header(http::header::USER_AGENT, BROWSER_UA)
            .header(http::header::RANGE, format!("bytes={start}-{end}"))
            .body(empty_body())
            .map_err(|e| format!("请求构造失败: {e}"))?;
        let resp = if let Some(c) = client {
            // 镜像域名：mirror_client 直连，体统一包成 BoxBody。
            let r = match tokio::time::timeout(HEAD_BUDGET, c.request(req)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(format!("镜像请求失败: {e}")),
                Err(_) => return Err("镜像响应头预算超时".to_string()),
            };
            r.map(|b| crate::server::protocol::BoxBody::new(b.map_err(std::io::Error::other)))
        } else {
            // 受管域：路由表 h2 通道。
            let host = url_host(&cur);
            let (up, _) = crate::pool::get_or_build(&host, log)
                .await
                .map_err(|e| format!("要通道失败: {e}"))?;
            match tokio::time::timeout(HEAD_BUDGET, upstream::h2_send(&up, &req, &None::<Bytes>)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(format!("直连请求失败: {e}")),
                Err(_) => return Err("直连响应头预算超时".to_string()),
            }
        };
        let status = resp.status();
        if status.is_redirection() {
            if let Some(loc) = resp.headers().get(http::header::LOCATION) {
                let loc = loc.to_str().map_err(|e| format!("跳转地址非法: {e}"))?;
                cur = resolve_location(&cur, loc);
                continue;
            }
        }
        if status != http::StatusCode::PARTIAL_CONTENT {
            return Err(format!("期望 206, 实得 {status}"));
        }
        let total = resp
            .headers()
            .get(http::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit('/').next())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| "响应缺 Content-Range 总长".to_string())?;
        let body = tokio::time::timeout(BODY_BUDGET, resp.into_body().collect())
            .await
            .map_err(|_| "片体预算超时".to_string())?
            .map_err(|e| format!("片体流错误: {e}"))?
            .to_bytes();
        return Ok((body, total));
    }
    Err("跟跳超过上限".to_string())
}

fn url_host(url: &str) -> String {
    url.split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

/// 通道任务与主控之间的消息。
enum Msg {
    /// 某片下载完成：(片起点, 数据, 通道号)。
    Data(u64, Bytes, usize),
    /// 某通道收工。
    Done(usize),
    /// 某通道失败后退出。
    Failed(usize, String),
}

/// 共享调度状态：阶段一各通道领专属片，阶段二从公共池抢片。
struct Shared {
    /// 阶段一：每个通道的专属片队列（片索引）。
    queues: Vec<VecDeque<usize>>,
    /// 阶段二：公共片池。
    pool: VecDeque<usize>,
    /// 1 = 均分阶段，2 = 重分后抢片阶段。
    phase: u8,
    /// 每通道已完成字节（实测速度分子）。
    done: Vec<u64>,
    /// 每通道是否存活。
    alive: Vec<bool>,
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
    // ① 探测：16KB 小片走直连（原 URL），拿总大小；这片留作文件开头。
    let (head, total) = fetch_range(url.to_string(), 0, PROBE_LEN - 1, true, log).await?;
    if head.len() as u64 != PROBE_LEN {
        return Err(format!("探测片只收到 {}B, 期望 {PROBE_LEN}B", head.len()));
    }
    (log)(&format!(
        "[下载器] 探测完成: 总大小 {total}B, 开头 {}B 已到手",
        head.len()
    ));
    set_status(|s| {
        s.stage = "分配通道".to_string();
        s.total = total;
        s.done = head.len() as u64;
    });

    // ② 通道清单：每个启用的镜像 + 一条直连（原 URL）。
    let mut channels: Vec<String> = crate::settings::worker_mirrors()
        .into_iter()
        .filter(|w| w.on && !w.invalid)
        .map(|w| mirror_url(&w.url, &w.template, url))
        .collect();
    channels.push(url.to_string()); // 直连垫底
    let n = channels.len();

    // 生成目标文件并预占全长：各片 seek 到自己的偏移写，互不重叠。
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("打开目标文件失败: {e}"))?;
    file.set_len(total)
        .map_err(|e| format!("预分配文件失败: {e}"))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("文件定位失败: {e}"))?;
    file.write_all(&head)
        .map_err(|e| format!("写入探测片失败: {e}"))?;

    // ③ 把剩余 [PROBE_LEN, total) 切成片。用户明确：总大小要减去 16KB。
    let remaining = total.saturating_sub(PROBE_LEN);
    let chunk = CHUNK_MIN.max(remaining / (n as u64 * 8).max(1));
    let chunk_count = if remaining == 0 {
        0
    } else {
        ((remaining + chunk - 1) / chunk) as usize
    };
    // 阶段一均分：片 i 轮转给通道 i % n。
    let mut queues = vec![VecDeque::new(); n];
    for i in 0..chunk_count {
        queues[i % n].push_back(i);
    }
    let shared = Arc::new(Mutex::new(Shared {
        queues,
        pool: VecDeque::new(),
        phase: 1,
        done: vec![0u64; n],
        alive: vec![true; n],
    }));
    set_status(|s| {
        s.stage = "下载中".to_string();
        s.channels = channels
            .iter()
            .enumerate()
            .map(|(i, u)| ChannelInfo {
                label: if i + 1 == n {
                    format!("直连 {}", host_of(u))
                } else {
                    host_of(u)
                },
                done: 0,
                alive: true,
            })
            .collect();
    });
    (log)(&format!(
        "[下载器] 剩余 {remaining}B 切成 {chunk_count} 片(每片 {chunk}B), 均分给 {n} 条通道"
    ));

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Msg>(chunk_count.max(16));
    let mut handles = Vec::new();
    for (me, base) in channels.iter().enumerate() {
        let base = base.clone();
        let sh = shared.clone();
        let tx = tx.clone();
        let log = log.clone();
        handles.push(tokio::spawn(async move {
            loop {
                // 取片：均分阶段领专属片，重分阶段从公共池抢片。
                let idx = {
                    let mut g = sh.lock().unwrap();
                    if g.phase == 1 {
                        g.queues[me].pop_front()
                    } else if g.alive[me] {
                        g.pool.pop_front()
                    } else {
                        None
                    }
                };
                let Some(i) = idx else {
                    if sh.lock().unwrap().phase == 2 {
                        let _ = tx.send(Msg::Done(me)).await;
                        break;
                    }
                    // 专属片领完了但还没到重分点：等 50ms 再看。
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let s = chunk_start(i, chunk);
                let e = chunk_end(i, chunk, total);
                let via_pool = me + 1 == n; // 最后一条是直连（受管域走路由表通道）
                match fetch_range(base.clone(), s, e - 1, via_pool, &log).await {
                    Ok((data, _)) => {
                        let len = data.len() as u64;
                        {
                            let mut g = sh.lock().unwrap();
                            g.done[me] = g.done[me].saturating_add(len);
                        }
                        if tx.send(Msg::Data(s, data, me)).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        (log)(&format!("[下载器] 通道 {me} 片 {i} 失败: {e}"));
                        // 失败片的索引退回公共池，交给别的通道重下。
                        {
                            let mut g = sh.lock().unwrap();
                            g.alive[me] = false;
                            g.phase = 2;
                            let rest: Vec<usize> = g.queues[me].drain(..).collect();
                            g.pool.push_back(i);
                            for r in rest {
                                g.pool.push_back(r);
                            }
                        }
                        let _ = tx.send(Msg::Failed(me, e)).await;
                        break;
                    }
                }
            }
        }));
    }
    drop(tx);

    // ④ 主控：收片写文件 + 3 秒重分。
    let mut wrote = PROBE_LEN;
    let mut finished = 0usize;
    let mut regrouped = false;
    let regroup_at = tokio::time::Instant::now() + REGROUP_AFTER;

    loop {
        if regrouped {
            if finished >= n {
                break;
            }
            let Some(msg) = rx.recv().await else { break };
            handle_msg(msg, &mut file, &mut wrote, total, &mut finished, log)?;
        } else {
            let now = tokio::time::Instant::now();
            let sleep = if now >= regroup_at {
                Duration::from_millis(0)
            } else {
                regroup_at - now
            };
            tokio::select! {
                msg = rx.recv() => {
                    let Some(msg) = msg else { break };
                    handle_msg(msg, &mut file, &mut wrote, total, &mut finished, log)?;
                }
                _ = tokio::time::sleep(sleep) => {
                    regroup(&shared, n, log);
                    regrouped = true;
                }
            }
        }
    }

    for h in handles {
        let _ = h.await;
    }

    // 重分若没触发（下载在 3 秒内就完了）也要收尾。
    if !regrouped {
        let mut g = shared.lock().unwrap();
        let mut leftover: Vec<usize> = Vec::new();
        for me in 0..n {
            leftover.extend(g.queues[me].drain(..));
        }
        for r in leftover {
            g.pool.push_back(r);
        }
    }

    file.flush().map_err(|e| format!("刷盘失败: {e}"))?;
    let final_size = file
        .metadata()
        .map_err(|e| format!("读文件元数据失败: {e}"))?
        .len();
    if final_size != total {
        return Err(format!("文件大小不符: {final_size} ≠ {total}"));
    }
    (log)(&format!("[下载器] 完成: {path} ({total}B)"));
    set_status(|s| {
        s.running = false;
        s.stage = "完成".to_string();
        s.done = total;
        s.percent = 100.0;
        for c in &mut s.channels {
            c.alive = false;
        }
    });
    Ok(())
}

/// 处理一条通道消息：数据按片偏移写文件，进度回状态。
fn handle_msg(
    msg: Msg,
    file: &mut std::fs::File,
    wrote: &mut u64,
    total: u64,
    finished: &mut usize,
    log: &LogFn,
) -> Result<(), String> {
    match msg {
        Msg::Data(start, data, me) => {
            file.seek(SeekFrom::Start(start))
                .map_err(|e| format!("文件定位失败: {e}"))?;
            file.write_all(&data)
                .map_err(|e| format!("写片失败: {e}"))?;
            *wrote = (*wrote).saturating_add(data.len() as u64);
            set_status(|s| {
                s.done = *wrote;
                s.percent = if total == 0 {
                    0.0
                } else {
                    (*wrote as f64 / total as f64 * 100.0).min(100.0)
                };
                if let Some(c) = s.channels.get_mut(me) {
                    c.done = c.done.saturating_add(data.len() as u64);
                }
            });
        }
        Msg::Done(me) => {
            *finished += 1;
            set_status(|s| {
                if let Some(c) = s.channels.get_mut(me) {
                    c.alive = false;
                }
            });
        }
        Msg::Failed(me, e) => {
            *finished += 1;
            (log)(&format!("[下载器] 通道 {me} 退出: {e}"));
            set_status(|s| {
                if let Some(c) = s.channels.get_mut(me) {
                    c.alive = false;
                }
            });
        }
    }
    Ok(())
}

/// 3 秒重分：按各通道已完成字节（实测速度）排优先级，把还没下完的片
/// 全收进公共池；零完成的通道直接掐断。快通道醒来时从池里多抢，慢的少抢。
fn regroup(shared: &Arc<Mutex<Shared>>, n: usize, log: &LogFn) {
    let mut g = shared.lock().unwrap();
    let mut pool = VecDeque::new();
    let mut ranks: Vec<(usize, u64)> = (0..n).map(|i| (i, g.done[i])).collect();
    ranks.sort_by(|a, b| b.1.cmp(&a.1));
    for i in 0..n {
        for rest in g.queues[i].drain(..) {
            pool.push_back(rest);
        }
        if g.done[i] == 0 {
            g.alive[i] = false; // 零速掐断
        }
    }
    (log)(&format!(
        "[下载器] 3 秒重分: 剩余 {} 片进公共池, 零速通道掐断, 前排字节 {:?}",
        pool.len(),
        ranks.iter().take(3).map(|(_, d)| *d).collect::<Vec<_>>()
    ));
    g.pool = pool;
    g.phase = 2;
}

fn host_of(url: &str) -> String {
    url.split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_new.rs"]
mod tests;
