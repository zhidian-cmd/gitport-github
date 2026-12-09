//! 唤醒泵：建连、发请求、读帧三件事都是 future，全部塞主循环的同一个池。
//! 帧到达 → 同步写盘 + 账本推进 + 记账，三者紧挨着，无消息、无 await 间隙。

use super::HEAD_BUDGET;
use super::TOTAL_DONE;
use super::cache;
use super::channel::{ChanRec, Registry};
use super::ledger::Ledger;
use crate::robot::h2_channel::H2Link;
use crate::server::protocol::BoxBody;
use crate::server::upstream::BROWSER_UA;
use crate::util::LogFn;
use bytes::Bytes;
use futures_util::stream::FuturesUnordered;
use http_body_util::BodyExt;
use hyper::client::conn::http2::SendRequest;
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

/// 僵尸判定：本段 0 字节且已重连 2 次仍无首字节、握段超此时限 → 弃段退出。
const ZOMBIE_SECS: u64 = 4;
/// 一条通道连续失败（建连/断流）这么多次就永久退出；有进展即清零。
pub(crate) const MAX_FAILURES: u32 = 5;

/// 主循环的异步唤醒。
pub(crate) enum Wake {
    /// 拨号结果（通道 id, 代次, 来源下标, 连接）。
    Conn(u32, u64, usize, Result<H2Link, String>),
    /// 发请求结果（通道 id, 代次, 响应头；流句柄与响应体随带回）。
    Sent(
        u32,
        u64,
        Result<(SendRequest<BoxBody>, hyper::Response<hyper::body::Incoming>), String>,
    ),
    /// 一帧（通道 id, 代次, 响应体, 帧结果）；响应体带回以便再次注册。
    Frame(u32, u64, hyper::body::Incoming, Option<Result<Bytes, hyper::Error>>),
}
pub(crate) type WakeFuture = Pin<Box<dyn Future<Output = Wake> + Send>>;

/// 确保通道有流可跑：有流句柄就发，工厂有活连接就克隆，都没有就拨（防同源双拨）。
pub(crate) fn pump_span(
    arc: &Arc<Mutex<ChanRec>>,
    reg: &mut Registry,
    ledger: &Ledger,
    wakes: &mut FuturesUnordered<WakeFuture>,
    log: &LogFn,
) {
    let (id, gen, has_conn, src, dial_host) = {
        let g = arc.lock().unwrap();
        (g.id, g.gen, g.conn.is_some(), g.src, g.dial_host.clone())
    };
    if has_conn {
        send_span(arc, ledger, wakes);
        return;
    }
    // 工厂有活连接：克隆发送句柄即在连接上开一条新流（零成本）。
    if let Some(link) = reg.sources[src].link.as_ref() {
        arc.lock().unwrap().conn = Some(link.tx.clone());
        send_span(arc, ledger, wakes);
        return;
    }
    // 拨号在途：等 Conn 唤醒后统一补泵。
    if reg.sources[src].dialing.is_some() {
        return;
    }
    // 本通道去拨：拨号者 id 记入工厂，防同源并发双拨。
    reg.sources[src].dialing = Some(id);
    let log2 = log.clone();
    wakes.push(Box::pin(async move {
        let r = super::probe::open_source(&dial_host, &log2).await;
        Wake::Conn(id, gen, src, r)
    }));
}

/// 用现有流发本段的 Range 请求。发送区间问账本要：从游标续传到段终点。
pub(crate) fn send_span(
    arc: &Arc<Mutex<ChanRec>>,
    ledger: &Ledger,
    wakes: &mut FuturesUnordered<WakeFuture>,
) {
    let (id, gen, conn, req);
    {
        let mut g = arc.lock().unwrap();
        let Some(c) = g.conn.take() else { return }; // 流句柄被别的 future 占用时跳过
        let Some((_start, end, cursor)) = ledger.holder_span(g.id) else {
            g.conn = Some(c);
            return;
        };
        if cursor >= end {
            g.conn = Some(c);
            return;
        }
        match range_req(&g.url, cursor, end) {
            Ok(r) => {
                id = g.id;
                gen = g.gen;
                conn = c;
                req = r;
            }
            Err(_) => {
                g.conn = Some(c);
                return;
            }
        }
    }
    wakes.push(Box::pin(async move {
        // ready/send_request 借走 &mut 句柄；返回后把句柄与响应体一起带回。
        let mut tx = conn;
        let result = async {
            tx.ready().await.map_err(|e| format!("流不可用: {e}"))?;
            tokio::time::timeout(HEAD_BUDGET, tx.send_request(req))
                .await
                .map_err(|_| "响应头预算超时".to_string())?
                .map(|resp| (tx, resp))
                .map_err(|e| format!("请求失败: {e}"))
        }
        .await;
        Wake::Sent(id, gen, result)
    }));
}

/// 给一条通道注册读帧 future：响应体从 ChanRec 取出，读完带回。
pub(crate) fn register_frame(
    arc: &Arc<Mutex<ChanRec>>,
    wakes: &mut FuturesUnordered<WakeFuture>,
) {
    let (id, gen, body) = {
        let mut g = arc.lock().unwrap();
        (g.id, g.gen, g.body.take())
    };
    let Some(body) = body else { return };
    wakes.push(Box::pin(async move {
        let mut b = body;
        // 只取数据帧；尾帧/ trailer 视作体结束。
        let r = match b.frame().await {
            Some(Ok(f)) => match f.into_data() {
                Ok(d) => Some(Ok(d)),
                Err(_) => None, // 尾帧：体结束
            },
            Some(Err(e)) => Some(Err(e)),
            None => None,
        };
        Wake::Frame(id, gen, b, r)
    }));
}

/// 一帧到达：同步写盘 + 账本推进 + 记账，无消息、无 await 间隙。
pub(crate) fn on_frame(
    ledger: &mut Ledger,
    reg: &mut Registry,
    wakes: &mut FuturesUnordered<WakeFuture>,
    id: u32,
    gen: u64,
    body: hyper::body::Incoming,
    frame: Option<Result<Bytes, hyper::Error>>,
    log: &LogFn,
) {
    let Some(arc) = reg.find(id) else { return };
    // 代次不符 = 旧段的在途帧：直接丢弃，绝不写进新段的文件。
    if arc.lock().unwrap().gen != gen {
        return;
    }
    match frame {
        Some(Ok(data)) => {
            // 边界只问账本：段不在册（已冻结/已交接）→ 帧作废。
            let Some((start, end, cursor)) = ledger.holder_span(id) else {
                return;
            };
            let mut g = arc.lock().unwrap();
            g.body = Some(body);
            if g.file.is_none() || cursor >= end {
                return;
            }
            // 硬终点：切尾后超出的字节不写盘也不记账。
            let n = (data.len() as u64).min(end - cursor) as usize;
            if n > 0 && g.file.as_mut().unwrap().write_all(&data[..n]).is_err() {
                drop(g);
                fail_span(ledger, reg, id, "写盘失败", log);
                return;
            }
            g.written += n as u64;
            g.failures = 0;
            if g.ttfb_ms.is_none() {
                if let Some(given) = g.given_at {
                    g.ttfb_ms = Some(given.elapsed().as_millis() as u64);
                    g.ever_out = true;
                }
            }
            drop(g);
            // 账本游标 = 磁盘真相（每帧同步推进，写多少进多少）。
            ledger.written(id, start, n as u64);
            TOTAL_DONE.fetch_add(n as u64, Ordering::Relaxed);
            if cursor + n as u64 >= end {
                ledger.complete_span(id);
                arc.lock().unwrap().file = None;
            } else {
                register_frame(&arc, wakes);
            }
        }
        Some(Err(e)) => {
            let (label, src) = {
                let mut g = arc.lock().unwrap();
                g.conn = None;
                (g.label.clone(), g.src)
            };
            // 流错误可能意味着连接已死：连工厂活连接一并清——活流不受影响
            // （清连接只挡新流）；真死了下轮 pump 自然重拨。
            if src < reg.sources.len() {
                reg.sources[src].link = None;
            }
            (log)(&format!("[下载器] {label} 流错误: {e}"));
            retry_span(ledger, reg, &arc, wakes, id, log);
        }
        None => {
            let Some((_start, end, cursor)) = ledger.holder_span(id) else { return };
            if cursor >= end {
                ledger.complete_span(id);
                arc.lock().unwrap().file = None;
            } else {
                retry_span(ledger, reg, &arc, wakes, id, log);
            }
        }
    }
}

/// 流断：账本以磁盘为准，重连续传；超限时弃段。
pub(crate) fn retry_span(
    ledger: &mut Ledger,
    reg: &mut Registry,
    arc: &Arc<Mutex<ChanRec>>,
    wakes: &mut FuturesUnordered<WakeFuture>,
    id: u32,
    log: &LogFn,
) {
    // 段不在册（已冻结/已交接）→ 无活可续。
    let Some((_start, end, cursor)) = ledger.holder_span(id) else { return };
    let (failures, zombie) = {
        let mut g = arc.lock().unwrap();
        g.failures += 1;
        g.reconnects += 1;
        (
            g.failures,
            g.reconnects >= 2 && g.ttfb_ms.is_none()
                && g.span_t0.elapsed().as_secs() >= ZOMBIE_SECS,
        )
    };
    if failures > MAX_FAILURES || zombie {
        fail_span(ledger, reg, id, if zombie { "零字节判僵尸" } else { "连续失败" }, log);
        return;
    }
    if cursor >= end {
        ledger.complete_span(id);
        arc.lock().unwrap().file = None;
        return;
    }
    arc.lock().unwrap().body = None;
    pump_span(arc, reg, ledger, wakes, log);
}

/// 段失败：分片兜底截到账本游标（正常时两者本就相等），余量交回账本，通道移除。
pub(crate) fn fail_span(
    ledger: &mut Ledger,
    reg: &mut Registry,
    id: u32,
    why: &str,
    log: &LogFn,
) {
    if let Some((start, _end, cursor)) = ledger.holder_span(id) {
        let _ = cache::truncate_part(start, cursor.saturating_sub(start));
        ledger.release(id);
    }
    if let Some((si, arc)) = reg.find_src(id) {
        reg.sources[si].fail_count += 1;
        // 拨号者死了：清拨号旗，同源其他通道才有人接着拨。
        if reg.sources[si].dialing == Some(id) {
            reg.sources[si].dialing = None;
        }
        (log)(&format!("[下载器] {} 弃段: {why}", arc.lock().unwrap().label));
    }
    reg.kill(id);
}

/// 构造一个 Range 请求（绝对 URI + UA + Range）。
/// h2 客户端从 URI 取 :scheme/:authority/:path——直接用绝对 URL，不拆 origin-form。
fn range_req(url: &str, from: u64, to: u64) -> Result<hyper::Request<BoxBody>, String> {
    hyper::Request::builder()
        .method(http::Method::GET)
        .uri(url)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(http::header::RANGE, format!("bytes={from}-{}", to.saturating_sub(1)))
        .body(crate::server::protocol::empty_body())
        .map_err(|e| e.to_string())
}
