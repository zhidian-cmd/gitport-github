//! 探路：工厂把第一批连接建好后并发探测——每条发 Range 0-{首片目标-1}，
//! 任一来源的第一个数据帧先到，就用它的响应头拿总大小；首片按整帧尽量多收
//! （目标 128KB，收多少算多少，绝不等于收完——连接反正要弃，读净毫无意义）。
//! 这一步只图尽快拿到大小信息，不评快慢不排名——源的真实快慢由起步后的实测
//! 速度说话。探测连接使命到此为止就地断——起步通道的连接在探路期已各自备好，
//! 拿到总大小即刻零等待发车。职责到「total + 首片」为止，之后归主流程。

use crate::robot::h1_channel::{self, H1Channel};
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use http_body_util::BodyExt;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 首片目标字节数。按整帧收，可能略超一帧（宁多勿漏，账本按实收记账）。
pub const PROBE_LEN: u64 = 128 * 1024;
/// 响应头预算。
const HEAD_BUDGET: Duration = Duration::from_secs(20);
/// 首帧等待预算（首帧迟迟不来的兜底，超时用已到部分）。
const BODY_BUDGET: Duration = Duration::from_secs(30);
/// 首帧到达后的收片时限：到点收多少算多少，绝不等收完——大部队在等总大小起步。
const HEAD_FILL: Duration = Duration::from_secs(2);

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
    /// 收片结束：(来源下标, 总大小, 实际首片, 连接随行弃用)。
    Done(u32, u64, Vec<u8>, H1Channel),
}

/// 构造 0-{首片目标-1} 的 Range 请求（origin-form + Host + UA）。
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

/// 并发探测一批已建好的连接，从首个响应者拿总大小与首片。
/// `chans`: (来源下标, 连接, 该源 url)。只取大小信息，不评源快慢；
/// 探测连接使命完成即弃——起步通道的连接探路期已各自备好。
pub async fn first_head(
    chans: Vec<(u32, H1Channel, String)>,
    log: &LogFn,
) -> Result<ProbeOut, String> {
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
            let mut fill_at: Option<Instant> = None;
            let mut first = true;
            loop {
                // 首帧前等 BODY_BUDGET；首帧到了只给 HEAD_FILL 收片——大部队在等。
                let remain = fill_at.unwrap_or(deadline).saturating_duration_since(Instant::now());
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
                            fill_at = Some(Instant::now() + HEAD_FILL);
                        }
                        // 整帧全收不截半帧：宁可比目标多收一帧，也不把已到的字节扔掉重下。
                        buf.extend_from_slice(d);
                        if buf.len() >= PROBE_LEN as usize {
                            break; // 目标收够即停；连接随后就弃，不必读净
                        }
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

    // 第一个首帧到达者供出总大小与首片。
    let (first_src, ttfb_ms, total) = loop {
        match rx.recv().await {
            Some(PEvent::First(idx, t, tot)) => break (idx, t, tot),
            Some(PEvent::Done(..)) => continue,
            None => return Err("所有来源都没拿到首帧".to_string()),
        }
    };
    // 等首响应源收体结束（用已到部分）拿首片；其余探测连接就地掐。
    loop {
        match rx.recv().await {
            Some(PEvent::Done(idx, _tot, head, ch)) if idx == first_src => {
                for (i, h) in &handles {
                    if *i != first_src {
                        h.abort();
                    }
                }
                let _ = ch; // 首响应源的探测连接：探测流已读净，起步通道用自己备好的连接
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
