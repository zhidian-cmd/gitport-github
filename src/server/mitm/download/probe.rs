//! 探路：工厂把第一批连接建好后并发探测——每源在自家 h2 连接上开一条流，
//! 发一个大 Range 请求，任一来源的第一个数据帧先到，就用它的响应头拿总大小
//! （响应头先于数据帧，首字节那一刻总大小已知）；首片 = 这一帧，记下立刻收手
//! 掐流——多收一帧都是让大部队白等。这一步只图尽快拿到大小信息，不评快慢不
//! 排名——源的真实快慢由起步后的实测速度说话。探测使命到此为止：探测流就地
//! 断，连接不掐（它就是工厂的主连接，起步通道克隆它的发送句柄即零等待开流）。
//! 职责到「total + 首片」为止，之后归主流程。

use crate::robot::h2_channel::{self, H2Link};
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use hyper::client::conn::http2::SendRequest;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 探测 Range 请求大小（与服务端肯推多少有关，与首片大小无关——首片=第一帧，多大记多大）。
pub const PROBE_LEN: u64 = 128 * 1024;
/// 响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 首帧等待预算（首帧迟迟不来的兜底）。
const BODY_BUDGET: Duration = Duration::from_secs(30);

/// 探测产出：总大小、首响应来源下标、首字节毫秒、实际首片。
pub struct ProbeOut {
    pub total: u64,
    pub first_src: u32,
    pub ttfb_ms: u64,
    pub head: Vec<u8>,
}

/// 探测事件。
enum PEvent {
    /// 首帧到达：(来源下标, 相对发出请求的毫秒, 总大小)。
    First(u32, u64, u64),
    /// 首帧记完：(来源下标, 总大小, 实际首片(=首帧))。
    Done(u32, u64, Vec<u8>),
}

/// 构造 0-{首片目标-1} 的 Range 请求（绝对 URI + UA；h2 的 :authority 从 URI 取）。
fn probe_req(url: &str) -> Result<hyper::Request<BoxBody>, String> {
    hyper::Request::builder()
        .method(http::Method::GET)
        .uri(url)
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

/// 给一个来源建连接：表内按延迟升序逐个 IP 试，表外走系统 DNS。
pub async fn open_source(host: &str, log: &LogFn) -> Result<H2Link, String> {
    if let Some(ips) = h2_channel::candidate_ips(host) {
        if ips.is_empty() {
            return Err(format!("{host} 候选 IP 全部冷却"));
        }
        let mut last = None;
        for ip in ips {
            match h2_channel::open_at(&ip).await {
                Ok(ch) => return Ok(ch),
                Err(e) => last = Some(e),
            }
        }
        return Err(last.unwrap_or_else(|| format!("{host} 表内全灭")));
    }
    h2_channel::open_by_name(host, log).await
}

/// 并发探测一批已建好的连接，从首个响应者拿总大小与首片。
/// `chans`: (来源下标, 该源连接上的流句柄, 该源 url)。只取大小信息，不评源快慢；
/// 探测流使命完成即弃——连接留着当工厂主连接，起步通道克隆它的发送句柄。
pub async fn first_head(
    chans: Vec<(u32, SendRequest<BoxBody>, String)>,
    log: &LogFn,
) -> Result<ProbeOut, String> {
    if chans.is_empty() {
        return Err("探路没有可用连接".to_string());
    }
    let n = chans.len();
    let (tx, mut rx) = mpsc::channel::<PEvent>(n * 2);
    let mut handles: Vec<(u32, tokio::task::JoinHandle<()>)> = Vec::new();

    for (idx, mut send, url) in chans {
        let tx = tx.clone();
        let h = tokio::spawn(async move {
            let Ok(req) = probe_req(&url) else { return };
            let t0 = Instant::now();
            let Ok(resp) = tokio::time::timeout(
                HEAD_BUDGET,
                async {
                    send.ready().await?;
                    send.send_request(req).await
                },
            )
            .await
            else {
                return; // 响应头预算超时
            };
            let Ok(resp) = resp else { return };
            if !(resp.status().is_success() || resp.status().is_redirection()) {
                return;
            }
            let total = content_total(&resp);
            if total == 0 {
                return;
            }
            let mut body = resp.into_body();
            let mut buf: Vec<u8> = Vec::new();
            let deadline = Instant::now() + BODY_BUDGET;
            loop {
                // 只等首帧：总大小在响应头里早已到手，大部队只差首帧的长度就能切段起步。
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
                        let ttfb = t0.elapsed().as_millis() as u64;
                        let _ = tx.send(PEvent::First(idx, ttfb, total)).await;
                        // 首帧整帧记下，立刻收手掐流——多收一帧都是让大部队白等。
                        buf.extend_from_slice(d);
                        break;
                    }
                    // 报错、流尽、超时：都收手，用已到部分。
                    Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
                }
            }
            let _ = tx.send(PEvent::Done(idx, total, buf)).await;
        });
        handles.push((idx, h));
    }
    drop(tx);

    // 第一个首帧到达者供出总大小与首片。
    let (first_src, ttfb_ms, total) = loop {
        match rx.recv().await {
            Some(PEvent::First(idx, t, tot)) => break (idx, t, tot),
            Some(PEvent::Done(..)) => continue,
            None => return Err("所有来源都没拿到首帧".to_string()),
        }
    };
    // 等首响应源的首帧记完拿首片；其余探测流就地掐（连接不受影响）。
    loop {
        match rx.recv().await {
            Some(PEvent::Done(idx, _tot, head)) if idx == first_src => {
                for (i, h) in &handles {
                    if *i != first_src {
                        h.abort();
                    }
                }
                (log)(&format!(
                    "[探路] 首响应源 {first_src} (首字节 {ttfb_ms}ms, 首片 {}B, 总 {total}B)",
                    head.len()
                ));
                return Ok(ProbeOut { total, first_src, ttfb_ms, head });
            }
            Some(_) => continue,
            None => return Err("首响应源收体未完成".to_string()),
        }
    }
}
