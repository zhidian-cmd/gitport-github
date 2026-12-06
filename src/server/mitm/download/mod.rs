//! 孤岛下载器：不挂代理总机、不转发浏览器 Range。
//! 第一期：探路（16KB 并发、首字节赢）→ 按来源数切一次 → 每来源一条通道跑一片 → 合并。
//! 每片流式落盘 `.cache/tmp/{起点}.part`，断点即文件长度。
//! merge.rs 是分片拼装纯工具（shard_fetch 也在用），本模块走 cache.rs 自己的落盘。

pub(crate) mod cache;
pub(crate) mod merge;
pub(crate) mod probe;
pub(crate) mod registry;

use crate::robot::h1_channel;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use serde::Serialize;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;

/// 单请求响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);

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

/// 通道任务与主控之间的消息。
enum Msg {
    /// 本片新增落盘字节。
    Data(u64),
    /// 某片跑完。
    Done,
    /// 某片失败。
    Failed(String),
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
    // ① 来源清单：每个启用的镜像 + 一条直连（原 URL）。
    let mut mirrors: Vec<(String, String)> = crate::settings::worker_mirrors()
        .into_iter()
        .filter(|w| w.on && !w.invalid)
        .map(|w| (host_of(&w.url), mirror_url(&w.url, &w.template, url)))
        .collect();
    mirrors.push(("直连".to_string(), url.to_string()));

    // ② 探路：16KB 并发，首字节赢，其余掐断。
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

    // ③ 目标路径 + 缓存目录。
    let full_path = target_path(path, url)?;
    cache::reset()?;
    (log)(&format!("[下载器] 落盘: {}", full_path.display()));
    // 片 0 = [0, 16KB)，赢家已拿到，直接写盘。
    std::fs::write(cache::part_path(0), &head).map_err(|e| format!("写首片失败: {e}"))?;

    // ④ 账本：每个建连成功的来源一条通道（赢家 id=0，其他 id=1）。
    let mut reg = registry::Registry::default();
    for p in &probes {
        let mut src = registry::Source::new(p.host.clone(), p.url.clone());
        let id = if p.win { 0 } else { 1 };
        src.add_channel(id, p.ip.clone(), p.dial_ms, p.ramp_ms);
        reg.insert(src);
    }

    // ⑤ 切分：片 0 已有，剩余按来源数切（每来源一片）。
    let n = probes.len() as u64;
    let remaining = total.saturating_sub(probe::PROBE_LEN);
    let chunk = if n == 0 {
        remaining
    } else {
        remaining.div_ceil(n).max(1)
    };
    (log)(&format!(
        "[下载器] 总 {total}B, 首片 {}B, 剩余 {remaining}B 按 {n} 来源切 {chunk}B/片",
        head.len()
    ));

    // ⑥ 起跑：每个来源 spawn 一条通道任务跑自己那片。
    set_status(|s| {
        s.stage = "下载中".to_string();
        s.total = total;
        s.done = head.len() as u64;
        s.channels = probes
            .iter()
            .map(|p| ChannelInfo {
                label: if p.host == "直连" {
                    format!("直连 {}", p.ip)
                } else {
                    p.host.clone()
                },
                done: 0,
                alive: true,
            })
            .collect();
    });

    let (tx, mut rx) = mpsc::channel::<Msg>(64);
    let mut expect = 0usize;
    for (i, p) in probes.iter().enumerate() {
        let start = probe::PROBE_LEN + i as u64 * chunk;
        if start >= total {
            break;
        }
        let end = (start + chunk).min(total);
        expect += 1;
        let host = p.host.clone();
        let dial_host = p.dial_host.clone();
        let url = p.url.clone();
        let ip = p.ip.clone();
        let log = log.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            channel_task(host, dial_host, url, ip, start, end, log, tx).await;
        });
    }
    drop(tx);

    // ⑦ 收消息。
    let mut done_bytes = head.len() as u64;
    let mut finished = 0usize;
    let mut errs: Vec<String> = Vec::new();
    while let Some(msg) = rx.recv().await {
        match msg {
            Msg::Data(n) => {
                done_bytes += n;
                set_status(|s| {
                    s.done = done_bytes;
                    s.percent = if s.total > 0 {
                        done_bytes as f64 / s.total as f64 * 100.0
                    } else {
                        0.0
                    };
                });
            }
            Msg::Done => {
                finished += 1;
                if finished == expect {
                    break;
                }
            }
            Msg::Failed(e) => {
                errs.push(e);
                finished += 1;
                if finished == expect {
                    break;
                }
            }
        }
    }

    // ⑧ 合并 + 校验。
    if !errs.is_empty() {
        (log)(&format!("[下载器] {} 片失败: {}", errs.len(), errs.join("; ")));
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

/// 一条通道跑一片：建通道 → 断点续传 → 流式读体写 .part。
/// host 是显示名（直连/镜像域名），dial_host 是实际建连域名。
async fn channel_task(
    host: String,
    dial_host: String,
    url: String,
    ip: String,
    start: u64,
    end: u64, // 不含
    log: LogFn,
    tx: mpsc::Sender<Msg>,
) {
    // 建通道：表内指定 ip，表外系统 DNS（用 dial_host 判断，不是"直连"这个显示名）。
    let opened = if h1_channel::candidate_ips(&dial_host).is_some() {
        h1_channel::open_at(&ip, &log).await
    } else {
        h1_channel::open_by_name(&dial_host, &log).await
    };
    let mut ch = match opened {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(Msg::Failed(format!("{host}: {e}"))).await;
            return;
        }
    };
    // 断点：已有长度即续传起点。
    let (mut file, have) = match cache::open_part_append(start) {
        Ok(v) => v,
        Err(e) => {
            let _ = tx.send(Msg::Failed(format!("{host}: {e}"))).await;
            return;
        }
    };
    let from = start + have;
    if from >= end {
        let _ = tx.send(Msg::Done).await;
        return;
    }
    // 请求：origin-form + Host 头。
    let uri: http::Uri = match url.parse() {
        Ok(u) => u,
        Err(e) => {
            let _ = tx.send(Msg::Failed(format!("{host}: URL 解析失败 {e}"))).await;
            return;
        }
    };
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let req = match hyper::Request::builder()
        .method(http::Method::GET)
        .uri(pq)
        .header(http::header::HOST, &host)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(
            http::header::RANGE,
            format!("bytes={from}-{}", end - 1),
        )
        .body(crate::server::protocol::empty_body())
    {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.send(Msg::Failed(format!("{host}: 请求构造失败 {e}"))).await;
            return;
        }
    };
    let resp = match ch.send(req, HEAD_BUDGET).await {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.send(Msg::Failed(format!("{host}: {e}"))).await;
            return;
        }
    };
    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
        let _ = tx
            .send(Msg::Failed(format!("{host}: 期望 206, 实得 {}", resp.status())))
            .await;
        return;
    }
    // 流式写盘。
    let mut body = resp.into_body();
    let mut written = 0u64;
    while let Some(frame) = body.frame().await {
        let Ok(f) = frame else { break };
        if let Some(d) = f.data_ref() {
            if d.is_empty() {
                continue;
            }
            if let Err(e) = file.write_all(d) {
                let _ = tx.send(Msg::Failed(format!("{host}: 写盘失败 {e}"))).await;
                return;
            }
            written += d.len() as u64;
            if tx.send(Msg::Data(d.len() as u64)).await.is_err() {
                return;
            }
        }
    }
    let _ = file.flush();
    // 校验片是否下满：服务器谎报 206 却给 0 字节时不能静默当完成。
    let need = end - from;
    if written < need {
        let _ = tx
            .send(Msg::Failed(format!(
                "{host}: 片 [{start},{end}) 只下 {written}/{need}B"
            )))
            .await;
        return;
    }
    (log)(&format!(
        "[下载器] {host} 片 [{start},{end}) 完成 {written}B"
    ));
    let _ = tx.send(Msg::Done).await;
}
