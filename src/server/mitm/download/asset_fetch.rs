//! 资产分片拉取机器人：调用方（资产库）已用 h2 通道拿到 1 号段，首段响应头
//! 顺带探明了压缩表示总大小；本机器人把剩余区间切成连续段、借通道架的 h1.1
//! 通道并行拉取（每段一次请求流式拉到底，段内不再切小块），交 merge 拼装成
//! 品字节奉还调用方——不落盘、不管去向。任一段重拨一次仍失败，或任何一致性
//! 校验不过（段定位漂移 / 压缩方式与首段不同锚 / 总长不符），整体放弃：返回
//! Err，调用方不入库，行为回落单流。

use crate::server::protocol::{self, BoxBody};
use crate::server::upstream;
use crate::util::LogFn;
use http::StatusCode;
use std::time::Duration;

use super::merge;
use super::rack::{self, RackChan};

/// 段的线上口径（压缩表示字节）：一次请求拉一段到底。
const SEGMENT_BYTES: u64 = 256 * 1024;
/// 并行段数上限：带宽聚合靠通道数，8 段足够覆盖单资产场景。
const MAX_STRANDS: u64 = 8;
/// 响应头预算。
const HEAD_BUDGET_SECS: u64 = 20;
/// 逐帧停滞界：连续零帧判装死。
const BODY_STALL_SECS: u64 = 30;

pub(crate) struct Segment {
    pub start: u64,
    pub data: Vec<u8>,
}

/// 拉取剩余区间并拼装成品（含首段）。失败 = Err（成品整体放弃）。
pub(crate) async fn fetch_remaining(
    host: &str,
    url: &str,
    total: u64,
    first: Segment,
    anchor_enc: Option<&str>,
    log: &LogFn,
) -> Result<Vec<u8>, String> {
    let first_end = first.start + first.data.len() as u64;
    if first_end >= total {
        return Err("首段已覆盖全文件, 无需分片".to_string());
    }
    let remaining = total - first_end;
    let strands = ((remaining + SEGMENT_BYTES - 1) / SEGMENT_BYTES).clamp(1, MAX_STRANDS);
    let span = remaining.div_ceil(strands);
    (log)(&format!(
        "[资产分片] {} 剩余 {remaining}B, 开 {strands} 段并行",
        url.rsplit('/').next().unwrap_or(url)
    ));

    // 每段一个任务；通道架并发拨（同 IP 单腿互斥），段间互不连累。
    let mut handles = Vec::with_capacity(strands as usize);
    let mut offset = first_end;
    for _ in 0..strands {
        let end = (offset + span).min(total) - 1;
        let (a, b) = (offset, end);
        offset = end + 1;
        handles.push(tokio::spawn(pull_range(
            host.to_string(),
            url.to_string(),
            a,
            b,
            total,
            anchor_enc.map(str::to_string),
            log.clone(),
        )));
    }
    let mut segs: Vec<(u64, Vec<u8>)> = Vec::with_capacity(handles.len() + 1);
    segs.push((first.start, first.data));
    for h in handles {
        match h.await {
            Ok(Ok(seg)) => segs.push((seg.start, seg.data)),
            Ok(Err(e)) => return Err(format!("分片拉取失败: {e}")),
            Err(e) => return Err(format!("分片任务异常: {e}")),
        }
    }
    merge::assemble(segs, total)
}

/// 单段拉取：借通道 → 请求 → 校验 → 收体；失败重拨一次，两拨皆败放弃本段
/// （整批随之放弃）。借到的通道健康即完璧归架。
async fn pull_range(
    host: String,
    url: String,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<String>,
    log: LogFn,
) -> Result<Segment, String> {
    let mut why = String::new();
    for attempt in 0..2 {
        if attempt > 0 {
            (log)(&format!(
                "[资产分片] {} 首拨失败({why}), 重拨一次",
                range_dbg(a, b)
            ));
        }
        let mut chans = rack::borrow(&host, 1, Duration::from_secs(3), &log).await;
        let Some(mut chan) = chans.pop() else {
            why = "通道架无货".to_string();
            continue;
        };
        match pull_on(&mut chan, &url, a, b, total, anchor_enc.as_deref()).await {
            Ok(data) => {
                chan.give_back();
                return Ok(Segment { start: a, data });
            }
            Err(e) => why = e, // chan Drop = 通道弃置 + 名额核销
        }
    }
    Err(format!("{} 两拨皆败: {why}", range_dbg(a, b)))
}

fn range_dbg(a: u64, b: u64) -> String {
    format!("分片{a}-{b}")
}

/// 在一条通道上拉 [a,b] 并做全套一致性校验。
async fn pull_on(
    chan: &mut RackChan,
    url: &str,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<&str>,
) -> Result<Vec<u8>, String> {
    // 与首段同一请求口径（AE 锚定同一种压缩表示，段才拼得拢）。
    let req = hyper::Request::builder()
        .uri(url)
        .header("accept", "*/*")
        .header("user-agent", upstream::BROWSER_UA)
        .header("accept-encoding", "br")
        .header("range", &format!("bytes={a}-{b}"))
        .body(protocol::empty_body())
        .map_err(|e| format!("请求构造失败({e})"))?;
    let resp = upstream::stream_on_h1(chan.upstream(), req, Duration::from_secs(HEAD_BUDGET_SECS))
        .await?;
    let (parts, body) = resp.into_parts();
    if parts.status != StatusCode::PARTIAL_CONTENT {
        return Err(format!("上游 {}, 未按分段交付", parts.status.as_u16()));
    }
    // 段定位必须与所求完全一致（防上游中途换版错位）。
    let cr = parts
        .headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let want_prefix = format!("bytes {a}-{b}/");
    if !cr.starts_with(&want_prefix) {
        return Err(format!("段定位漂移: 期望 {want_prefix}…, 实得 {cr:?}"));
    }
    // 总长必须与首段探明的标称一致。
    let got_total = cr
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("content-range 总长不可读: {cr:?}"))?;
    if got_total != total {
        return Err(format!("总长漂移: 首段 {total}, 本段 {got_total}"));
    }
    // 压缩方式必须与首段同锚。
    let enc = parts
        .headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if enc.as_deref() != anchor_enc {
        return Err(format!(
            "压缩方式漂移: 首段 {anchor_enc:?}, 本段 {enc:?}"
        ));
    }
    let data = collect_stall(body, Duration::from_secs(BODY_STALL_SECS)).await?;
    if data.len() as u64 != b - a + 1 {
        return Err(format!(
            "段长不符: 期望 {}, 实得 {}",
            b - a + 1,
            data.len()
        ));
    }
    Ok(data)
}

/// 逐帧收体：只设停滞界不设总时限；连续 stall 零帧判装死。
async fn collect_stall(mut body: BoxBody, stall: Duration) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(stall, http_body_util::BodyExt::frame(&mut body)).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(d) = frame.into_data() {
                    out.extend_from_slice(&d);
                }
            }
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(None) => return Ok(out),
            Err(_) => return Err(format!("体停滞超 {stall:?} 零帧, 判装死")),
        }
    }
}
