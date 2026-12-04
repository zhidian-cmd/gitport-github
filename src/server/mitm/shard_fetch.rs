//! 通用分片拉取器：给 URL，还你完整内容。总机引路（模块→下载门→总机直连
//! 判序第一环）——githubassets/camo/viewscreen 全域 + 任何域的媒体扩展名路径都进这里。
//! 姿势（原资产库绝活，缓存已退役）：按 host 要 h2 通道（池子有就给、没有
//! 现场建），128KB 初片既探总大小又当 1 号分片；剩余 ÷128KB 向上取整（无
//! 顶格）每段等分，同一条 h2 通道并发开流；全部到齐按序合并校验后直接回给
//! 浏览器，不落盘。失败重试一次仍败 → 502，干脆利落。
//! 切这么碎是因为资产 IP 真的太闲：并发拉满，速度换上去。
use super::download::merge;
use crate::server::protocol::{self, BoxBody, Incoming};
use crate::server::upstream;
use crate::util::LogFn;
use bytes::Bytes;
use http::StatusCode;

/// 首段/段粒度口径（压缩表示字节）：首请求既探大小也当 1 号分片；
/// 剩余区间按此粒度定段数（向上取整，无顶格），每段等分。
/// 大小信息在响应头里，头到手即发续段、与初片并行——初片大小只决定
/// "多大资产一片拿下"与"大资产切多碎"，不影响探明速度。
const SEGMENT_BYTES: u64 = 128 * 1024;
const HEAD_STALL_SECS: u64 = 30;
const BODY_STALL_SECS: u64 = 30;

/// 域级接管：三域全域进模块。
const SHARD_HOSTS: &[&str] = &[
    "github.githubassets.com",
    "camo.githubusercontent.com",
    "viewscreen.githubusercontent.com",
];

/// 媒体扩展名：任何域路径长这个长相就进模块（主站 .png 跳牌的落点、raw
/// 图片、user-images 内嵌视频全被罩住）。
const MEDIA_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".mp4", ".webm", ".mov",
];

/// 段数公式：剩余 ÷128KB 向上取整，无顶格。
fn strand_count(remaining: u64) -> u64 {
    remaining.div_ceil(SEGMENT_BYTES)
}

/// 引路判定：域级全域 + 任何域路径媒体扩展名。
pub(super) fn takes(host: &str, path_with_query: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if SHARD_HOSTS.contains(&h.as_str()) {
        return true;
    }
    let path = path_with_query.split('?').next().unwrap_or("");
    let lower = path.to_ascii_lowercase();
    MEDIA_EXTS.iter().any(|e| lower.ends_with(e))
}

/// 门入口：接管式拉取，返回 None 仅当请求不带 Range 且判定允许（总机不再
/// 回落）。成功回完整内容响应；拉取失败回 502。
pub(super) async fn serve(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
) -> axum::response::Response<BoxBody> {
    let path = super::path_of(req.uri());
    let url = format!("https://{host}{path}");
    match fetch_full(log, &url, req).await {
        Ok(resp) => resp,
        Err(e) => {
            (log)(&format!("[分片] {host}{path} 拉取放弃({e})"));
            plain_502()
        }
    }
}

/// 拉取全程：通道 → 初片探大小 → 按需开段 → 合并 → 组响应。
async fn fetch_full(
    log: &LogFn,
    url: &str,
    req: &hyper::Request<Incoming>,
) -> Result<axum::response::Response<BoxBody>, String> {
    let name = url.rsplit('/').next().unwrap_or(url);
    // 防盗链域（如 pximg）每次请求都验 Referer——初片与续段都得带。
    let referer = req
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // ① 通道：池子现款，有就给、没有现场建。
    let (up, _fresh) = crate::pool::get_or_build(
        url.replacen("https://", "", 1)
            .split('/')
            .next()
            .unwrap_or(""),
        log,
    )
    .await
    .map_err(|e| format!("要通道失败: {e}"))?;
    // ② 初片请求：br + Range 首段；透传浏览器的条件请求头（304 才拿得到）。
    let mut builder = hyper::Request::builder()
        .uri(url)
        .header("accept", "*/*")
        .header("user-agent", upstream::BROWSER_UA)
        .header("accept-encoding", "br")
        .header("range", &format!("bytes=0-{}", SEGMENT_BYTES - 1));
    for cond in ["if-none-match", "if-modified-since", "referer"] {
        if let Some(v) = req.headers().get(cond) {
            builder = builder.header(cond, v.clone());
        }
    }
    let req2 = builder
        .body(protocol::empty_body())
        .map_err(|e| format!("请求构造失败({e})"))?;
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(HEAD_STALL_SECS),
        upstream::h2_send(&up, &req2, &None::<Bytes>),
    )
    .await
    .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
    let (parts, body) = resp.into_parts();

    // ③ 304：浏览器缓存仍有效，原样回（空体）。
    if parts.status == StatusCode::NOT_MODIFIED {
        let hdrs = replay_headers(&parts.headers, 0);
        return Ok(build_response(StatusCode::NOT_MODIFIED, hdrs, Bytes::new()));
    }
    // ④ 206：响应头免费探明总大小，按大小分流。
    if parts.status == StatusCode::PARTIAL_CONTENT {
        let (seg_end, total) = parse_content_range(parts.headers.get("content-range"))
            .ok_or_else(|| "content-range 不可读".to_string())?;
        let first = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
            .await
            .map_err(|e| format!("初片收体失败({e})"))?;
        if first.len() as u64 != seg_end + 1 {
            return Err(format!(
                "初片长度不符(要 {}, 得 {})",
                seg_end + 1,
                first.len()
            ));
        }
        if total <= SEGMENT_BYTES {
            // 小货：初片即全文件，头手术后回。
            let hdrs = replay_headers(&parts.headers, first.len());
            (log)(&format!("[分片] {name} 初片即全部 ({}B)", first.len()));
            return Ok(build_response(StatusCode::OK, hdrs, first));
        }
        // 大货：初片当 1 号分片，剩余开段并发拉，合并后回。
        let remaining = total - first.len() as u64;
        let strands = strand_count(remaining);
        (log)(&format!(
            "[分片] {name} 总 {total}B, 初片 {}B 在手, 开 {strands} 段并发",
            first.len()
        ));
        let enc = parts
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut segs = vec![(0u64, first.to_vec())];
        let mut futs = Vec::with_capacity(strands as usize);
        let mut offset = first.len() as u64;
        for _ in 0..strands {
            let end = (offset + remaining.div_ceil(strands)).min(total) - 1;
            let (a, b) = (offset, end);
            offset = end + 1;
            futs.push(pull_range_h2(
                &up,
                url,
                a,
                b,
                total,
                enc.as_deref(),
                referer.as_deref(),
                log,
            ));
        }
        for r in futures_util::future::join_all(futs).await {
            match r {
                Ok(seg) => segs.push(seg),
                Err(e) => return Err(e),
            }
        }
        let full = merge::assemble(segs, total)?;
        (log)(&format!(
            "[分片] {name} 合并完成 ({}B)",
            full.len()
        ));
        let hdrs = replay_headers(&parts.headers, full.len());
        return Ok(build_response(StatusCode::OK, hdrs, Bytes::from(full)));
    }
    // ⑤ 其余状态码（200 不理 Range / 404 等）：收体原样回。
    let collected = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("收体失败({e})"))?;
    let hdrs: Vec<Vec<String>> = parts
        .headers
        .iter()
        .filter(|(k, _)| !k.as_str().eq_ignore_ascii_case("set-cookie"))
        .map(|(k, v)| vec![k.as_str().to_string(), v.to_str().unwrap_or("").to_string()])
        .collect();
    if parts.status == StatusCode::OK {
        (log)(&format!("[分片] {name} 整包 {}B (200)", collected.len()));
    }
    Ok(build_response(parts.status, hdrs, collected))
}

/// 逐帧收体：只设停滞界不设总时限；连续 stall 零帧判装死。
async fn collect_stall_bounded(
    mut body: BoxBody,
    stall: std::time::Duration,
) -> Result<Bytes, String> {
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(stall, http_body_util::BodyExt::frame(&mut body)).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(d) = frame.into_data() {
                    out.extend_from_slice(&d);
                }
            }
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(None) => return Ok(Bytes::from(out)),
            Err(_) => return Err(format!("体停滞超 {stall:?} 零帧, 判装死")),
        }
    }
}

/// content-range 解析：`bytes 0-262143/1234567` → (末偏移, 总长)；起点非 0 或不可读返回 None。
fn parse_content_range(v: Option<&hyper::header::HeaderValue>) -> Option<(u64, u64)> {
    let s = v?.to_str().ok()?;
    let rest = s.strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let total = total.trim().parse::<u64>().ok()?;
    let (a, b) = range.trim().split_once('-')?;
    let start = a.trim().parse::<u64>().ok()?;
    let end = b.trim().parse::<u64>().ok()?;
    (start == 0).then_some((end, total))
}

/// 回放头手术：拼装成品按完整文件交付——剥 Range 痕迹与分段长度，补全文件长度。
fn replay_headers(map: &hyper::HeaderMap, body_len: usize) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = map
        .iter()
        .filter(|(k, _)| {
            let k = k.as_str();
            !k.eq_ignore_ascii_case("set-cookie")
                && !k.eq_ignore_ascii_case("content-range")
                && !k.eq_ignore_ascii_case("content-length")
        })
        .map(|(k, v)| vec![k.as_str().to_string(), v.to_str().unwrap_or("").to_string()])
        .collect();
    out.push(vec!["content-length".to_string(), body_len.to_string()]);
    out
}

fn build_response(
    status: StatusCode,
    hdrs: Vec<Vec<String>>,
    body: Bytes,
) -> axum::response::Response<BoxBody> {
    let mut b = axum::response::Response::builder().status(status);
    for kv in &hdrs {
        if let (Ok(k), Ok(v)) = (
            hyper::header::HeaderName::from_bytes(kv[0].as_bytes()),
            hyper::header::HeaderValue::from_str(&kv[1]),
        ) {
            b = b.header(k, v);
        }
    }
    b.body(protocol::full_body(body)).unwrap()
}

fn plain_502() -> axum::response::Response<BoxBody> {
    axum::response::Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(protocol::full_body(Bytes::from_static(b"upstream unavailable")))
        .unwrap()
}

/// 单段拉取：失败重试一次，两拨皆败放弃本段（整批随之放弃）。
async fn pull_range_h2(
    up: &crate::pool::ledger::H2Upstream,
    url: &str,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<&str>,
    referer: Option<&str>,
    log: &LogFn,
) -> Result<(u64, Vec<u8>), String> {
    let mut why = String::new();
    for attempt in 0..2 {
        if attempt > 0 {
            (log)(&format!("[分片] 段{a}-{b} 首拨失败({why}), 重试一次"));
        }
        match pull_on_h2(up, url, a, b, total, anchor_enc, referer).await {
            Ok(data) => return Ok((a, data)),
            Err(e) => why = e,
        }
    }
    Err(format!("段{a}-{b} 两拨皆败: {why}"))
}

/// 在 h2 通道上拉 [a,b] 并做全套一致性校验（与初片同一请求口径：AE 锚定同
/// 一种压缩表示，段才拼得拢）。
async fn pull_on_h2(
    up: &crate::pool::ledger::H2Upstream,
    url: &str,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<&str>,
    referer: Option<&str>,
) -> Result<Vec<u8>, String> {
    let mut builder = hyper::Request::builder()
        .uri(url)
        .header("accept", "*/*")
        .header("user-agent", upstream::BROWSER_UA)
        .header("accept-encoding", "br")
        .header("range", &format!("bytes={a}-{b}"));
    if let Some(r) = referer {
        builder = builder.header("referer", r);
    }
    let req = builder
        .body(protocol::empty_body())
        .map_err(|e| format!("请求构造失败({e})"))?;
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(HEAD_STALL_SECS),
        upstream::h2_send(up, &req, &None::<Bytes>),
    )
    .await
    .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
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
    // 总长必须与初片探明的标称一致。
    let got_total = cr
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("content-range 总长不可读: {cr:?}"))?;
    if got_total != total {
        return Err(format!("总长漂移: 初片 {total}, 本段 {got_total}"));
    }
    // 压缩方式必须与初片同锚。
    let enc = parts
        .headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if enc.as_deref() != anchor_enc {
        return Err(format!("压缩方式漂移: 初片 {anchor_enc:?}, 本段 {enc:?}"));
    }
    let data = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("段收体失败({e})"))?;
    if data.len() as u64 != b - a + 1 {
        return Err(format!("段长不符: 期望 {}, 实得 {}", b - a + 1, data.len()));
    }
    Ok(data.to_vec())
}

#[cfg(test)]
#[path = "../../tests/server/mitm/shard_fetch_tests.rs"]
mod shard_fetch_tests;
