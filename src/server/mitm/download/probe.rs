//! 探路：工厂把第一批连接建好后并发探测——每源在自家 h2 连接上开一条流，
//! 发一个大 Range 请求，任一来源的第一个数据帧先到，就用它的响应头拿总大小
//! （响应头先于数据帧，首字节那一刻总大小已知）；首片 = 这一帧，记下立刻收手
//! 掐流——多收一帧都是让大部队白等。这一步只图尽快拿到大小信息，不评快慢不
//! 排名——源的真实快慢由起步后的实测速度说话。探测使命到此为止：探测流就地
//! 断，连接不掐（它就是工厂的主连接，起步通道克隆它的发送句柄即零等待开流）。
//! 职责到「total + 首片」为止，之后归主流程。

use super::HEAD_BUDGET;
use super::first_win::first_data_frame;
use crate::pool::ledger::H2Upstream;
use crate::server::upstream::{self};
use crate::util::LogFn;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 探测 Range 请求大小（与服务端肯推多少有关，与首片大小无关——首片=第一帧，多大记多大）。
pub const PROBE_LEN: u64 = 128 * 1024;
/// 首帧等待预算（首帧迟迟不来的兜底）。
const BODY_BUDGET: Duration = Duration::from_secs(30);

/// 探测产出：总大小、首响应来源下标、首字节毫秒、实际首片。
pub struct ProbeOut {
    pub total: u64,
    pub first_src: u32,
    pub ttfb_ms: u64,
    pub head: Vec<u8>,
}

/// 从 Content-Range 读总大小。
fn content_total<B>(resp: &hyper::Response<B>) -> u64 {
    resp.headers()
        .get(http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit('/').next())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// 给一个来源拿通道：统一走池子（表内竞速/串发，表外 memo+by-name）。
pub async fn open_source(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    crate::pool::channel_for(host, log).await.map(|(u, _)| u)
}

/// 并发探测一批池通道，从首个响应者拿总大小与首片。
/// `chans`: (来源下标, 该源池通道, 该源 url)。只取大小信息，不评源快慢；
/// 探测流使命完成即弃——连接留在池子里，起步通道在同一通道上开流。
pub async fn first_head(
    chans: Vec<(u32, H2Upstream, String)>,
    log: &LogFn,
) -> Result<ProbeOut, String> {
    if chans.is_empty() {
        return Err("探路没有可用连接".to_string());
    }
    let n = chans.len();
    let (tx, mut rx) = mpsc::channel::<(u32, u64, u64, Vec<u8>)>(n);
    let mut handles: Vec<(u32, tokio::task::JoinHandle<()>)> = Vec::new();

    for (idx, up, url) in chans {
        let tx = tx.clone();
        let h = tokio::spawn(async move {
            let Ok(req) = super::range_req(&url, 0, PROBE_LEN)
                .map_err(|e| format!("请求构造失败: {e}"))
            else {
                return;
            };
            let t0 = Instant::now();
            let Ok((resp, _ms)) = upstream::stream_on(&up, &req, &None, HEAD_BUDGET).await else {
                return; // 响应头预算超时/请求失败
            };
            if !(resp.status().is_success() || resp.status().is_redirection()) {
                return;
            }
            let total = content_total(&resp);
            if total == 0 {
                return;
            }
            let mut buf: Vec<u8> = Vec::new();
            let mut ttfb = 0u64;
            // 只等首帧：总大小在响应头里早已到手，大部队只差首帧的长度就能切段起步。
            let (stop, _body) =
                first_data_frame(resp.into_body(), Instant::now() + BODY_BUDGET).await;
            if let super::first_win::FirstFrame::Got(d) = stop {
                // 首帧整帧记下，立刻收手——多收一帧都是让大部队白等。
                ttfb = t0.elapsed().as_millis() as u64;
                buf.extend_from_slice(&d);
            }
            // 一次上报：(来源, 首字节毫秒, 总大小, 首片)；空首片 = 该源没等到帧。
            let _ = tx.send((idx, ttfb, total, buf)).await;
        });
        handles.push((idx, h));
    }
    drop(tx);

    // 首个拿到首帧的源供总大小与首片；其余探测流就地掐（连接不受影响）。
    let (first_src, ttfb_ms, total, head) = loop {
        match rx.recv().await {
            Some((idx, t, tot, head)) if !head.is_empty() => {
                for (i, h) in &handles {
                    if *i != idx {
                        h.abort();
                    }
                }
                (log)(&format!(
                    "[探路] 首响应源 {idx} (首字节 {t}ms, 首片 {}B, 总 {tot}B)",
                    head.len()
                ));
                break (idx, t, tot, head);
            }
            Some(_) => continue, // 没等到首帧的源
            None => return Err("所有来源都没拿到首帧".to_string()),
        }
    };
    Ok(ProbeOut { total, first_src, ttfb_ms, head })
}
