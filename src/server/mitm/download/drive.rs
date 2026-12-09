//! 唤醒泵：建连、发请求、读帧三件事都是 future，全部塞主循环的同一个池。
//! 帧到达 → 同步写盘 + 账本推进 + 记账，三者紧挨着，无消息、无 await 间隙。

use super::HEAD_BUDGET;
use super::TOTAL_DONE;
use super::cache;
use super::channel::{ChanRec, Registry};
use super::ledger::Ledger;
use crate::pool::ledger::H2Upstream;
use crate::server::protocol::BoxBody;
use crate::server::upstream::{self, BROWSER_UA};
use crate::util::LogFn;
use bytes::Bytes;
use futures_util::stream::FuturesUnordered;
use http_body_util::BodyExt;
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
    /// 取通道结果（通道 id, 代次, 来源下标, 池通道）。
    Conn(u32, u64, usize, Result<H2Upstream, String>),
    /// 发请求结果（通道 id, 代次, 响应）。
    Sent(u32, u64, Result<hyper::Response<BoxBody>, String>),
    /// 一帧（通道 id, 代次, 响应体, 帧结果）；响应体带回以便再次注册。
    Frame(u32, u64, BoxBody, Option<Result<Bytes, std::io::Error>>),
    /// 一条流的测速定时器到点（流 id, 代次）；主循环只算这一条、算完续挂下一拍。
    Sample(u32, u64),
}
pub(crate) type WakeFuture = Pin<Box<dyn Future<Output = Wake> + Send>>;

/// 确保流有连接可跑：把 dial_host 交给池子 channel_for（表内竞速/串发、表外 by-name），
/// 池里现成连接直接复用、没有才由池子去建。下载器只认 host、不碰 IP、不建通道。
/// 连接用毕即弃、不挂在流上；别的流出错也不摘这条连接。
pub(crate) fn pump_span(
    arc: &Arc<Mutex<ChanRec>>,
    wakes: &mut FuturesUnordered<WakeFuture>,
    log: &LogFn,
) {
    let (id, gen, src, dial_host) = {
        let g = arc.lock().unwrap();
        (g.id, g.gen, g.src, g.dial_host.clone())
    };
    let log2 = log.clone();
    wakes.push(Box::pin(async move {
        let r = super::probe::open_source(&dial_host, &log2).await;
        Wake::Conn(id, gen, src, r)
    }));
}

/// 用现取的池连接发本段的 Range 请求。发送区间问账本要：从游标续传到段终点。
pub(crate) fn send_span(
    arc: &Arc<Mutex<ChanRec>>,
    ledger: &Ledger,
    wakes: &mut FuturesUnordered<WakeFuture>,
    up: H2Upstream,
) {
    let (id, gen, req);
    {
        let g = arc.lock().unwrap();
        let Some((_start, end, cursor)) = ledger.holder_span(g.id) else {
            return;
        };
        if cursor >= end {
            return;
        }
        match range_req(&g.url, cursor, end) {
            Ok(r) => {
                id = g.id;
                gen = g.gen;
                req = r;
            }
            Err(_) => return,
        }
    }
    wakes.push(Box::pin(async move {
        let result = async {
            let (resp, _ms) = upstream::stream_on(&up, &req, &None, HEAD_BUDGET).await?;
            Ok(resp)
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
    body: BoxBody,
    frame: Option<Result<Bytes, std::io::Error>>,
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
                    let t = given.elapsed().as_millis() as u64;
                    g.ttfb_ms = Some(t);
                    g.ever_out = true;
                    // 首帧实测回写源级爬坡：切尾/扩容/派发的爬坡项从此是真实值。
                    reg.sources[g.src].ramp_ms = t;
                    // 有进展即清零：恢复"连续失败才封印"的本意，源吐了字节就恢复参选资格。
                    reg.sources[g.src].fail_count = 0;
                }
            }
            drop(g);
            // 账本游标 = 磁盘真相（每帧同步推进，写多少进多少）。
            ledger.written(id, start, n as u64);
            TOTAL_DONE.fetch_add(n as u64, Ordering::Relaxed);
            if cursor + n as u64 >= end {
                ledger.complete_span(id);
                super::channel::retire_chan(reg, id);
            } else {
                register_frame(&arc, wakes);
            }
        }
        Some(Err(e)) => {
            let label = arc.lock().unwrap().label.clone();
            // 只弃这条流、不摘池连接：同一连接上其他流照用。
            // 连接真断开了 ConnDriver 会自摘，下轮 pump 从池子取不到会重建。
            (log)(&format!("[下载器] {label} 流错误: {e}"));
            retry_span(ledger, reg, &arc, wakes, id, log);
        }
        None => {
            let Some((_start, end, cursor)) = ledger.holder_span(id) else { return };
            if cursor >= end {
                ledger.complete_span(id);
                super::channel::retire_chan(reg, id);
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
        super::channel::retire_chan(reg, id);
        return;
    }
    arc.lock().unwrap().body = None;
    pump_span(arc, wakes, log);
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
        (log)(&format!("[下载器] {} 弃段: {why}", arc.lock().unwrap().label));
    }
    super::channel::retire_chan(reg, id);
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
