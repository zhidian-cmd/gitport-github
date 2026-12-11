//! 通用分片拉取器：总机送来的资产单，给 URL 还完整内容；h2 通道并发拉满换速度。
//! 例外：use_h1 名单域（viewscreen）单开 h1 专路——每段一条 h1 连接用完即弃不进池
//! （该域服务端 h2 单连接并发流受限，实验锁定）。
//! 做法：128KB 初片探大小兼 1 号分片，剩余等分并发开流，到齐合并不落盘；重试一次仍败回 502。
use super::download::cache::check_sequential;
use super::plain_502;
use crate::robot::hands::Dialed;
use crate::robot::{serial_dial_skip, DialProto, DialSkip};
use crate::server::upstream::{self, BoxBody, Incoming};
use crate::util::LogFn;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;

/// 段粒度：初片与续段统一按此切。
const SEGMENT_BYTES: u64 = 128 * 1024;
const HEAD_STALL_SECS: u64 = 30;
const BODY_STALL_SECS: u64 = 30;

/// 段数 = 剩余 ÷ 粒度向上取整，无上限。
fn strand_count(remaining: u64) -> u64 {
    remaining.div_ceil(SEGMENT_BYTES)
}

/// h1 直拨名单：该域分片每段一条 h1 连接（服务端 h2 单连接并发流受限，实验锁定）。
fn use_h1(host: &str) -> bool {
    host == "viewscreen.githubusercontent.com"
}

/// 门入口：接管拉取，成功回完整内容响应，失败回 502。use_h1 域单开 h1 专路，其余走 h2 池。
pub(super) async fn serve(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
) -> axum::response::Response<BoxBody> {
    let path = super::path_of(req.uri());
    let url = format!("https://{host}{path}");
    let fetched = if use_h1(host) {
        fetch_full_h1(log, &url, host, req).await
    } else {
        fetch_full(log, &url, req).await
    };
    match fetched {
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
    // ① 通道：池里有现成的就用，没有现场建。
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
    let req2 = probe_request(url, req)?;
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
        return Ok(super::page_cache::response_from_strings(
            StatusCode::NOT_MODIFIED.as_u16(),
            &hdrs,
            Bytes::new(),
            None,
        ));
    }
    // ④ 206：响应头免费探明总大小，按大小分流。
    if parts.status == StatusCode::PARTIAL_CONTENT {
        let (seg_end, total) = parse_content_range(parts.headers.get("content-range"))
            .ok_or_else(|| "content-range 不可读".to_string())?;
        if total <= SEGMENT_BYTES {
            // 小文件：初片收完即全文件，修头后回。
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
            let hdrs = replay_headers(&parts.headers, first.len());
            (log)(&format!("[分片] {name} 初片即全部 ({}B)", first.len()));
            return Ok(super::page_cache::response_from_strings(
                StatusCode::OK.as_u16(),
                &hdrs,
                first,
                None,
            ));
        }
        // 大文件：头一到就开段并发，不等初片收完——初片流继续收着当 1 号分片，
        // 与并发段同时跑（首包即切，省一整段 128KB 的串行等待）。
        let remaining = total - SEGMENT_BYTES;
        let strands = strand_count(remaining);
        (log)(&format!(
            "[分片] {name} 总 {total}B, 头到即开 {strands} 段并发, 初片 {SEGMENT_BYTES}B 同步收"
        ));
        let enc = parts
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut futs = Vec::with_capacity(strands as usize);
        let mut offset = SEGMENT_BYTES;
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
        // 初片与并发段同跑，两拨都收完才拼（错误语义不变：任何一段败整单败）。
        let (first_res, strand_res) = tokio::join!(
            collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS)),
            futures_util::future::join_all(futs)
        );
        let first = first_res.map_err(|e| format!("初片收体失败({e})"))?;
        if first.len() as u64 != seg_end + 1 {
            return Err(format!(
                "初片长度不符(要 {}, 得 {})",
                seg_end + 1,
                first.len()
            ));
        }
        let mut segs = vec![(0u64, first.to_vec())];
        for r in strand_res {
            match r {
                Ok(seg) => segs.push(seg),
                Err(e) => return Err(e),
            }
        }
        let full = assemble(segs, total)?;
        (log)(&format!(
            "[分片] {name} 合并完成 ({}B)",
            full.len()
        ));
        let hdrs = replay_headers(&parts.headers, full.len());
        return Ok(super::page_cache::response_from_strings(
            StatusCode::OK.as_u16(),
            &hdrs,
            Bytes::from(full),
            None,
        ));
    }
    // ⑤ 其余状态码（200 不理 Range / 404 等）：收体原样回。
    let collected = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("收体失败({e})"))?;
    let hdrs: Vec<Vec<String>> = super::snapshot_headers(&parts.headers, &[]);
    if parts.status == StatusCode::OK {
        (log)(&format!("[分片] {name} 整包 {}B (200)", collected.len()));
    }
    Ok(super::page_cache::response_from_strings(
        parts.status.as_u16(),
        &hdrs,
        collected,
        None,
    ))
}

/// 逐帧收体：只设停滞界不设总时限，单帧停滞超时判装死。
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

/// 回放头：成品按完整文件交付——剥分段痕迹，补全文件长度。
fn replay_headers(map: &hyper::HeaderMap, body_len: usize) -> Vec<Vec<String>> {
    let mut out = super::snapshot_headers(map, &["content-range", "content-length"]);
    out.push(vec!["content-length".to_string(), body_len.to_string()]);
    out
}

/// 初片请求构造（h1/h2 两路共用）：br + Range 首段；透传浏览器的条件请求头（304 才拿得到）。
fn probe_request(
    url: &str,
    req: &hyper::Request<Incoming>,
) -> Result<hyper::Request<BoxBody>, String> {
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
    builder
        .body(upstream::empty_body())
        .map_err(|e| format!("请求构造失败({e})"))
}

/// 段请求构造（h1/h2 两腿共用）：Range + br + 浏览器 UA，防盗链域带 Referer。
fn range_request(
    url: &str,
    a: u64,
    b: u64,
    referer: Option<&str>,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut builder = hyper::Request::builder()
        .uri(url)
        .header("accept", "*/*")
        .header("user-agent", upstream::BROWSER_UA)
        .header("accept-encoding", "br")
        .header("range", &format!("bytes={a}-{b}"));
    if let Some(r) = referer {
        builder = builder.header("referer", r);
    }
    builder
        .body(upstream::empty_body())
        .map_err(|e| format!("请求构造失败({e})"))
}

/// 段响应三道校验（h1/h2 两腿共用）：必须 206 分段交付；段定位与所求完全一致、
/// 总长与初片探明标称一致（防上游换版错位）；压缩方式与初片同锚（压缩一致才拼得拢）。
fn check_segment(
    parts: &http::response::Parts,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<&str>,
) -> Result<(), String> {
    if parts.status != StatusCode::PARTIAL_CONTENT {
        return Err(format!("上游 {}, 未按分段交付", parts.status.as_u16()));
    }
    let cr = parts
        .headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let want_prefix = format!("bytes {a}-{b}/");
    if !cr.starts_with(&want_prefix) {
        return Err(format!("段定位漂移: 期望 {want_prefix}…, 实得 {cr:?}"));
    }
    let got_total = cr
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("content-range 总长不可读: {cr:?}"))?;
    if got_total != total {
        return Err(format!("总长漂移: 初片 {total}, 本段 {got_total}"));
    }
    let enc = parts
        .headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if enc.as_deref() != anchor_enc {
        return Err(format!("压缩方式漂移: 初片 {anchor_enc:?}, 本段 {enc:?}"));
    }
    Ok(())
}

/// 单段拉取失败重试一次，两败则整批放弃。校验 accept-encoding 与初片同锚（压缩一致才拼得拢）、
/// 段定位与总长不漂移（防上游换版错位）。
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
        let leg: Result<Vec<u8>, String> = async {
            let req = range_request(url, a, b, referer)?;
            let resp = tokio::time::timeout(
                std::time::Duration::from_secs(HEAD_STALL_SECS),
                upstream::h2_send(up, &req, &None::<Bytes>),
            )
            .await
            .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
            let (parts, body) = resp.into_parts();
            check_segment(&parts, a, b, total, anchor_enc)?;
            let data = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
                .await
                .map_err(|e| format!("段收体失败({e})"))?;
            if data.len() as u64 != b - a + 1 {
                return Err(format!("段长不符: 期望 {}, 实得 {}", b - a + 1, data.len()));
            }
            Ok(data.to_vec())
        }
        .await;
        match leg {
            Ok(data) => return Ok((a, data)),
            Err(e) => why = e,
        }
    }
    Err(format!("段{a}-{b} 两拨皆败: {why}"))
}

/* ---------- h1 专路（use_h1 名单域）：一段一条连接，用完即弃不进池 ---------- */

/// hyper h1 把 URI 原样上请求行且不自动补 Host：绝对-form 无 Host 会被 GitHub 边缘
/// 路由到默认后端（实测回 4B "OK"）。发送前改 origin-form + 显式补 Host。
fn h1_origin_form(mut req: hyper::Request<BoxBody>) -> Result<hyper::Request<BoxBody>, String> {
    let host = req
        .uri()
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("h1 请求缺 authority: {}", req.uri()))?
        .to_string();
    let origin = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    *req.uri_mut() = origin
        .parse()
        .map_err(|e| format!("origin-form 改写失败({origin}): {e}"))?;
    let value = hyper::header::HeaderValue::from_str(&host)
        .map_err(|e| format!("host 头构造失败({host}): {e}"))?;
    req.headers_mut().insert("host", value);
    Ok(req)
}

/// h1 发送栈：一条连接一个请求。连接随响应体用完即弃，本函数返回后发送端即弃，
/// 连接任务读完体自灭。
async fn h1_send(
    dialed: Dialed,
    req: hyper::Request<BoxBody>,
) -> Result<hyper::Response<BoxBody>, String> {
    let req = h1_origin_form(req)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(dialed))
        .await
        .map_err(|e| format!("h1 握手失败: {e}"))?;
    tokio::spawn(conn);
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("h1 发送: {e}"))?;
    Ok(resp.map(|b| BoxBody::new(b.map_err(std::io::Error::other))))
}

/// h1 专路全程：拨一条 h1 发初片探大小 → 按需每段各拨一条 h1 → 合并 → 组响应。
/// 流程与 fetch_full 同构，只是通道从池换成一连接一请求的 h1 直拨。
async fn fetch_full_h1(
    log: &LogFn,
    url: &str,
    host: &str,
    req: &hyper::Request<Incoming>,
) -> Result<axum::response::Response<BoxBody>, String> {
    let name = url.rsplit('/').next().unwrap_or(url);
    // 防盗链域（如 pximg）每次请求都验 Referer——初片与续段都得带。
    let referer = req
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // ① 初片：专域不进池，自己拨一条 h1。
    let dialed = serial_dial_skip(
        DialSkip {
            host,
            tls_handshake: true,
            proto: DialProto::H1,
        },
        Some(log),
    )
    .await
    .map_err(|e| format!("h1 拨号失败: {e}"))?
    .0;
    let req2 = probe_request(url, req)?;
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(HEAD_STALL_SECS),
        h1_send(dialed, req2),
    )
    .await
    .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
    let (parts, body) = resp.into_parts();

    // ③ 304：浏览器缓存仍有效，原样回（空体）。
    if parts.status == StatusCode::NOT_MODIFIED {
        let hdrs = replay_headers(&parts.headers, 0);
        return Ok(super::page_cache::response_from_strings(
            StatusCode::NOT_MODIFIED.as_u16(),
            &hdrs,
            Bytes::new(),
            None,
        ));
    }
    // ④ 206：响应头免费探明总大小，按大小分流。
    if parts.status == StatusCode::PARTIAL_CONTENT {
        let (seg_end, total) = parse_content_range(parts.headers.get("content-range"))
            .ok_or_else(|| "content-range 不可读".to_string())?;
        if total <= SEGMENT_BYTES {
            // 小文件：初片收完即全文件，修头后回。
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
            let hdrs = replay_headers(&parts.headers, first.len());
            (log)(&format!("[分片] {name} 初片即全部 ({}B)", first.len()));
            return Ok(super::page_cache::response_from_strings(
                StatusCode::OK.as_u16(),
                &hdrs,
                first,
                None,
            ));
        }
        // 大文件：头一到就开段并发（h1：每段一条独立连接），初片流继续收着当 1 号分片。
        let remaining = total - SEGMENT_BYTES;
        let strands = strand_count(remaining);
        (log)(&format!(
            "[分片] {name} 总 {total}B, 头到即开 {strands} 段并发(h1), 初片 {SEGMENT_BYTES}B 同步收"
        ));
        let enc = parts
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut futs = Vec::with_capacity(strands as usize);
        let mut offset = SEGMENT_BYTES;
        for _ in 0..strands {
            let end = (offset + remaining.div_ceil(strands)).min(total) - 1;
            let (a, b) = (offset, end);
            offset = end + 1;
            futs.push(pull_range_h1(
                host, url, a, b, total, enc.as_deref(), referer.as_deref(), log,
            ));
        }
        // 初片与并发段同跑，两拨都收完才拼（错误语义不变：任何一段败整单败）。
        let (first_res, strand_res) = tokio::join!(
            collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS)),
            futures_util::future::join_all(futs)
        );
        let first = first_res.map_err(|e| format!("初片收体失败({e})"))?;
        if first.len() as u64 != seg_end + 1 {
            return Err(format!(
                "初片长度不符(要 {}, 得 {})",
                seg_end + 1,
                first.len()
            ));
        }
        let mut segs = vec![(0u64, first.to_vec())];
        for r in strand_res {
            match r {
                Ok(seg) => segs.push(seg),
                Err(e) => return Err(e),
            }
        }
        let full = assemble(segs, total)?;
        (log)(&format!(
            "[分片] {name} 合并完成 ({}B)",
            full.len()
        ));
        let hdrs = replay_headers(&parts.headers, full.len());
        return Ok(super::page_cache::response_from_strings(
            StatusCode::OK.as_u16(),
            &hdrs,
            Bytes::from(full),
            None,
        ));
    }
    // ⑤ 其余状态码（200 不理 Range / 404 等）：收体原样回。
    let collected = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("收体失败({e})"))?;
    let hdrs: Vec<Vec<String>> = super::snapshot_headers(&parts.headers, &[]);
    if parts.status == StatusCode::OK {
        (log)(&format!("[分片] {name} 整包 {}B (200)", collected.len()));
    }
    Ok(super::page_cache::response_from_strings(
        parts.status.as_u16(),
        &hdrs,
        collected,
        None,
    ))
}

/// h1 单段拉取：一段拨一条自己的 h1 连接（用完即弃），失败重试一次（重拨新连接），
/// 两败则整批放弃。校验与 h2 腿共用（check_segment）。
async fn pull_range_h1(
    host: &str,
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
        let leg: Result<Vec<u8>, String> = async {
            let dialed = serial_dial_skip(
                DialSkip {
                    host,
                    tls_handshake: true,
                    proto: DialProto::H1,
                },
                Some(log),
            )
            .await
            .map_err(|e| format!("h1 拨号失败: {e}"))?
            .0;
            let req = range_request(url, a, b, referer)?;
            let resp = tokio::time::timeout(
                std::time::Duration::from_secs(HEAD_STALL_SECS),
                h1_send(dialed, req),
            )
            .await
            .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
            let (parts, body) = resp.into_parts();
            check_segment(&parts, a, b, total, anchor_enc)?;
            let data = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
                .await
                .map_err(|e| format!("段收体失败({e})"))?;
            if data.len() as u64 != b - a + 1 {
                return Err(format!("段长不符: 期望 {}, 实得 {}", b - a + 1, data.len()));
            }
            Ok(data.to_vec())
        }
        .await;
        match leg {
            Ok(data) => return Ok((a, data)),
            Err(e) => why = e,
        }
    }
    Err(format!("段{a}-{b} 两拨皆败: {why}"))
}

/// 校验并拼装：segments 可乱序；缺口/重叠/总长不符返回 Err。
fn assemble(mut segments: Vec<(u64, Vec<u8>)>, expected_total: u64) -> Result<Vec<u8>, String> {
    segments.sort_by_key(|(s, _)| *s);
    let mut pos = 0u64;
    let mut out = Vec::with_capacity(expected_total.min(u64::from(u32::MAX)) as usize);
    for (start, data) in segments {
        check_sequential(start, pos)?;
        pos += data.len() as u64;
        out.extend_from_slice(&data);
    }
    if pos != expected_total {
        return Err(format!("拼装总长 {pos} ≠ 标称 {expected_total}"));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../../tests/server/mitm/shard_fetch_tests.rs"]
mod shard_fetch_tests;

#[cfg(test)]
#[path = "../../tests/server/mitm/merge_tests.rs"]
mod assemble_tests;
