//! 探路：每个来源（镜像 + 直连）并发发一个 16KB Range 请求，首字节先到者赢、其余当场掐。
//! 交出每个来源拨通的 ip / 建连毫秒 / 是否赢；赢家读满 16KB 作为文件第一片。

use crate::robot::h1_channel::{self, H1Channel};
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use bytes::Bytes;
use http_body_util::BodyExt;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 探测片大小。
pub const PROBE_LEN: u64 = 16 * 1024;
/// 探测响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 赢家读满 16KB 的预算。
const FILL_BUDGET: Duration = Duration::from_secs(30);

/// 一个来源的探测结果。
pub struct Probed {
    /// 显示名（镜像域名，或"直连"）。
    pub host: String,
    /// 实际建连域名（直连时 = URL 里的 github.com；镜像 = 镜像域名）。
    pub dial_host: String,
    pub url: String,
    pub ip: String,
    pub dial_ms: u64,
    pub ramp_ms: u64,
    /// 是否首字节先到（赢家）。
    pub win: bool,
    /// 赢家拿到的 16KB；非赢家为空。
    pub head: Bytes,
    /// 文件总大小（赢家从 Content-Range 读出；非赢家 0）。
    pub total: u64,
}

/// 构造一个 16KB Range 请求（origin-form + Host 头）。
fn probe_req(host: &str, url: &str) -> Result<hyper::Request<BoxBody>, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("URL 解析失败: {e}"))?;
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    hyper::Request::builder()
        .method(http::Method::GET)
        .uri(pq)
        .header(http::header::HOST, host)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(http::header::RANGE, format!("bytes=0-{}", PROBE_LEN - 1))
        .body(crate::server::protocol::empty_body())
        .map_err(|e| format!("请求构造失败: {e}"))
}

/// 给一个来源建通道：表内按延迟升序逐个 IP 试，表外走系统 DNS。
async fn open_source(host: &str, log: &LogFn) -> Result<H1Channel, String> {
    if let Some(ips) = h1_channel::candidate_ips(host) {
        if ips.is_empty() {
            return Err(format!("{host} 候选 IP 全部冷却"));
        }
        let mut last = None;
        for ip in ips {
            match h1_channel::open_at(&ip, log).await {
                Ok(ch) => return Ok(ch),
                Err(e) => last = Some(e),
            }
        }
        return Err(last.unwrap_or_else(|| format!("{host} 表内全灭")));
    }
    h1_channel::open_by_name(host, log).await
}

/// 并发探测所有来源。返回每个建连成功来源的结果（赢家带 16KB）。
/// mirrors: (host, 拼好的下载地址) 清单，最后一条是直连（host="直连"）。
pub async fn probe_all(
    mirrors: Vec<(String, String)>,
    log: &LogFn,
) -> Result<Vec<Probed>, String> {
    let n = mirrors.len();
    let (arrive_tx, mut arrive_rx) = mpsc::channel::<(String, u64)>(n);
    let (head_tx, mut head_rx) = mpsc::channel::<(String, Bytes, u64)>(n);
    let (open_tx, mut open_rx) = mpsc::channel::<(String, String, u64)>(n); // (host, ip, dial_ms)

    let mut handles: Vec<(String, tokio::task::JoinHandle<()>)> = Vec::new();
    for (host, murl) in mirrors.iter() {
        let host = host.clone();
        // 建连用 URL 里的真实域名（直连时 host 显示名是"直连"，但域名得是 github.com）。
        let dial_host = crate::server::mitm::download::host_of(murl);
        let murl = murl.clone();
        let arrive_tx = arrive_tx.clone();
        let head_tx = head_tx.clone();
        let open_tx = open_tx.clone();
        let log = log.clone();
        let hh = host.clone();
        let handle = tokio::spawn(async move {
            let mut ch = match open_source(&dial_host, &log).await {
                Ok(c) => c,
                // 建连失败也要回执，否则主流程收不满 n 条死等。
                Err(_) => {
                    let _ = open_tx.send((host.clone(), String::new(), 0)).await;
                    return;
                }
            };
            let _ = open_tx.send((host.clone(), ch.ip.clone(), ch.dial_ms)).await;
            let req = match probe_req(&dial_host, &murl) {
                Ok(r) => r,
                Err(_) => return,
            };
            let t_first = Instant::now();
            let resp = match ch.send(req, HEAD_BUDGET).await {
                Ok(r) => r,
                Err(_) => return,
            };
            let status = resp.status();
            if !(status.is_success() || status.is_redirection()) {
                return;
            }
            let total = resp
                .headers()
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit('/').next())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let mut body = resp.into_body();
            // 读第一块数据 = 首字节到达。
            let mut buf: Vec<u8> = Vec::with_capacity(PROBE_LEN as usize);
            let mut got_first = false;
            let fill = tokio::time::timeout(FILL_BUDGET, async {
                while let Some(frame) = body.frame().await {
                    let Ok(f) = frame else { break };
                    if let Some(d) = f.data_ref() {
                        if !d.is_empty() {
                            if !got_first {
                                got_first = true;
                                // 首字节到达：报时间，主任务据此判赢家。
                                let ramp = t_first.elapsed().as_millis() as u64;
                                let _ = arrive_tx.send((host.clone(), ramp)).await;
                            }
                            buf.extend_from_slice(d);
                            if buf.len() as u64 >= PROBE_LEN {
                                break;
                            }
                        }
                    }
                }
            })
            .await;
            if fill.is_ok() && !buf.is_empty() {
                let _ = head_tx.send((host, Bytes::from(buf), total)).await;
            }
        });
        handles.push((hh, handle));
    }
    drop(arrive_tx);
    drop(head_tx);
    drop(open_tx);

    // 先收所有"建连回执"（失败的 ip 为空，过滤掉）。
    let mut opens: Vec<(String, String, u64)> = Vec::new();
    let mut got = 0usize;
    while got < n {
        match open_rx.recv().await {
            Some((host, ip, ms)) => {
                got += 1;
                if !ip.is_empty() {
                    opens.push((host, ip, ms));
                }
            }
            None => break,
        }
    }
    if opens.is_empty() {
        return Err("没有来源建连成功".to_string());
    }

    // 收第一个"首字节到达"的判赢家，其余当场掐断。
    let (win_host, win_ramp) = match arrive_rx.recv().await {
        Some(v) => v,
        None => return Err("所有来源都没拿到首字节".to_string()),
    };
    for (h, handle) in handles.iter() {
        if h != &win_host {
            handle.abort();
        }
    }
    // 等赢家读满 16KB：其他通道可能抢先发了 head，只认赢家那条。
    let (head, total) = tokio::time::timeout(FILL_BUDGET, async {
        loop {
            match head_rx.recv().await {
                Some((h, b, t)) if h == win_host => break (b, t),
                Some(_) => continue,
                None => break (Bytes::new(), 0),
            }
        }
    })
    .await
    .map_err(|_| "赢家读满 16KB 超时".to_string())?;
    if head.is_empty() {
        return Err(format!("赢家 {win_host} 没交出 16KB"));
    }
    for (_, handle) in handles.iter() {
        handle.abort();
    }
    (log)(&format!(
        "[探路] 首字节赢家 {win_host} (爬坡 {win_ramp}ms, 首片 {}B)",
        head.len()
    ));

    // 组装：所有建连成功来源都记（赢家带 16KB）。
    let mut out = Vec::with_capacity(opens.len());
    for (host, ip, dial_ms) in opens {
        let win = host == win_host;
        let url = mirrors
            .iter()
            .find(|(h, _)| h == &host)
            .map(|(_, u)| u.clone())
            .unwrap_or_default();
        let dial_host = crate::server::mitm::download::host_of(&url);
        out.push(Probed {
            host,
            dial_host,
            url,
            ip,
            dial_ms,
            ramp_ms: if win { win_ramp } else { 0 },
            win,
            head: if win { head.clone() } else { Bytes::new() },
            total: if win { total } else { 0 },
        });
    }
    Ok(out)
}
