//! 探路：工厂把第一批连接建好后外包竞速——每条发 Range 0-8191，
//! 谁的第一个数据帧先到谁赢；读赢家 content-range 得总大小，首片按实际到货记
//! （可能小于 8192，甚至 0）。输家连接就地断，赢家连接连同首片交还复用。
//! 职责到「total + 赢家首片」为止，之后归主流程。

use crate::robot::h1_channel::{self, H1Channel};
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 探测请求字节数（首片上限，实际到货可能更少）。
pub const PROBE_LEN: u64 = 8 * 1024;
/// 响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 收体整体预算（超时用已到部分）。
const BODY_BUDGET: Duration = Duration::from_secs(30);
/// 赢家定后等输家收尾的宽限：8KB 读净只要毫秒级，超时才弃连接。
const LOSE_DRAIN: Duration = Duration::from_secs(2);

/// 探路产出：总大小、赢家来源下标、首字节毫秒、实际首片。
pub struct ProbeOut {
    pub total: u64,
    pub winner: u32,
    pub ttfb_ms: u64,
    pub head: Vec<u8>,
}

/// 竞速事件。
enum PEvent {
    /// 首帧到达：(来源下标, 相对发出请求的毫秒, 总大小)。
    First(u32, u64, u64),
    /// 收体结束：(来源下标, 总大小, 实际首片, 连接交还)。
    Done(u32, u64, Vec<u8>, H1Channel),
}

/// 构造 0-8191 的 Range 请求（origin-form + Host + UA）。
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

/// 从 Content-Range 读总大小。
fn content_total(resp: &hyper::Response<hyper::body::Incoming>) -> u64 {
    resp.headers()
        .get(http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit('/').next())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// 给一个来源建通道：表内按延迟升序逐个 IP 试，表外走系统 DNS。
pub async fn open_source(host: &str, log: &LogFn) -> Result<H1Channel, String> {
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

/// 在一批已建好的连接上并发竞速。
/// `chans`: (来源下标, 连接, 该源 url)。返回赢家产出 + 全部竞速完的连接（按来源下标），
/// 起步通道全量复用，不再重拨。
pub async fn race(
    chans: Vec<(u32, H1Channel, String)>,
    log: &LogFn,
) -> Result<(ProbeOut, Vec<(u32, H1Channel)>), String> {
    if chans.is_empty() {
        return Err("探路没有可用连接".to_string());
    }
    let n = chans.len();
    let (tx, mut rx) = mpsc::channel::<PEvent>(n * 2);
    let mut handles: Vec<(u32, tokio::task::JoinHandle<()>)> = Vec::new();

    for (idx, mut ch, url) in chans {
        let tx = tx.clone();
        let h = tokio::spawn(async move {
            let dial_host = crate::server::mitm::download::host_of(&url);
            let Ok(req) = probe_req(&dial_host, &url) else { return };
            let t0 = Instant::now();
            let Ok(resp) = ch.send(req, HEAD_BUDGET).await else { return };
            if !(resp.status().is_success() || resp.status().is_redirection()) {
                return;
            }
            let total = content_total(&resp);
            if total == 0 {
                return;
            }
            let mut body = resp.into_body();
            let mut buf: Vec<u8> = Vec::with_capacity(PROBE_LEN as usize);
            let deadline = Instant::now() + BODY_BUDGET;
            let mut first = true;
            loop {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    break;
                }
                match tokio::time::timeout(remain, body.frame()).await {
                    Ok(Some(Ok(f))) => {
                        let Some(d) = f.data_ref() else { continue };
                        if d.is_empty() {
                            continue;
                        }
                        if first {
                            let ttfb = t0.elapsed().as_millis() as u64;
                            let _ = tx.send(PEvent::First(idx, ttfb, total)).await;
                            first = false;
                        }
                        // 首片只留前 PROBE_LEN 字节，但继续读到流尽——
                        // 这条连接要交还复用，H1.1 下一条请求前必须把响应体读干净。
                        let take = (PROBE_LEN as usize).saturating_sub(buf.len()).min(d.len());
                        buf.extend_from_slice(&d[..take]);
                    }
                    // 报错、流尽、超时：都收手，用已到部分。
                    Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
                }
            }
            let _ = tx.send(PEvent::Done(idx, total, buf, ch)).await;
        });
        handles.push((idx, h));
    }
    drop(tx);

    let mut conns: Vec<(u32, H1Channel)> = Vec::new();
    // 第一个首帧到达者赢；路上到的 Done 连接顺手收下。
    let (winner, ttfb_ms, total) = loop {
        match rx.recv().await {
            Some(PEvent::First(idx, t, tot)) => break (idx, t, tot),
            Some(PEvent::Done(idx, _tot, _head, ch)) => conns.push((idx, ch)),
            None => return Err("所有来源都没拿到首帧".to_string()),
        }
    };
    // 等赢家收体结束（用已到部分），它的连接随 Done 交还。
    let head = loop {
        match rx.recv().await {
            Some(PEvent::Done(idx, _tot, head, ch)) => {
                let is_winner = idx == winner;
                conns.push((idx, ch));
                if is_winner {
                    break head;
                }
            }
            Some(_) => continue,
            None => return Err("赢家收体未完成".to_string()),
        }
    };
    // 宽限：等其余家把 8KB 读净（毫秒级），连接全量交还；超时才就地掐。
    let deadline = Instant::now() + LOSE_DRAIN;
    while conns.len() < n {
        let remain = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remain, rx.recv()).await {
            Ok(Some(PEvent::Done(idx, _tot, _head, ch))) => conns.push((idx, ch)),
            Ok(Some(_)) | Ok(None) | Err(_) => break,
        }
    }
    for (i, h) in &handles {
        if !conns.iter().any(|(idx, _)| idx == i) {
            h.abort();
        }
    }
    (log)(&format!(
        "[探路] 首帧赢家源 {winner} (首字节 {ttfb_ms}ms, 首片 {}B, 总 {total}B), 连接复用 {}/{}",
        head.len(),
        conns.len(),
        n
    ));
    Ok((ProbeOut { total, winner, ttfb_ms, head }, conns))
}
