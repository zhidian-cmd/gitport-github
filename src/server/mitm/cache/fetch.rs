//! 分片拉取器：给一个 URL 还完整内容；128KB 初片探大小兼 1 号分片，剩余等分并发开流，到齐合并。
//! 纯拉取不认识缓存——不查库存、不登记在途、不落盘，组装与入库都在调用方（取/存）。
use crate::server::mitm::download::cache::check_sequential;
use crate::server::upstream::{self, BoxBody, Incoming};
use crate::util::LogFn;
use bytes::Bytes;
use http::StatusCode;

/// 段粒度：初片与续段统一按此切。
const SEGMENT_BYTES: u64 = 128 * 1024;
const HEAD_STALL_SECS: u64 = 30;
const BODY_STALL_SECS: u64 = 30;

/// 段数 = 剩余 ÷ 粒度向上取整，无上限。
fn strand_count(remaining: u64) -> u64 {
    remaining.div_ceil(SEGMENT_BYTES)
}

/// 表外媒体拉取入口（取的资格表分支调）：提取 referer 与条件头，骑池通道拉整包；组装与 502 在调用方。
pub(in crate::server::mitm) async fn pull(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    let path = super::super::path_of(req.uri());
    let url = format!("https://{host}{path}");
    let referer = req
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let conds: Vec<(String, String)> = ["if-none-match", "if-modified-since"]
        .iter()
        .filter_map(|c| {
            req.headers()
                .get(*c)
                .and_then(|v| v.to_str().ok())
                .map(|v| (c.to_string(), v.to_string()))
        })
        .collect();
    let (up, _fresh) = crate::pool::get_or_build(host, log).await?;
    fetch_retried(&up, host, &url, referer.as_deref(), &conds, log).await
}

/// 资产任务拉取（存在途任务用）：调用方给池通道 + 拒流重试；不带条件头（要全量 200 入库，不替浏览器做 304 舞），防盗链域带 Referer。
pub(in crate::server::mitm) async fn pull_on(
    up: crate::pool::ledger::H2Upstream,
    url: &str,
    host: &str,
    referer: Option<&str>,
    log: &LogFn,
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    fetch_retried(&up, host, url, referer, &[], log).await
}

/// 整包直答拉取（viewscreen 存用 / 图库续期问询共用）：不带 Range 的普通 GET；
/// conds = 条件请求头（空表 = 无条件重拉）。该域接受 Range 但分段不可靠，停滞界（头/体各 30s）在本函数自管。
pub(in crate::server::mitm) async fn pull_whole_plain(
    up: crate::pool::ledger::H2Upstream,
    url: &str,
    host: &str,
    log: &LogFn,
    conds: &[(String, String)],
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    let path = path_of_url(url);
    // 外层超时当场报错；内层 Err 才是 h2 发送错误（含拒流，重试）。
    let resp = retry_on_refused(
        || async {
            let req = whole_request(url, host, conds)?;
            tokio::time::timeout(
                std::time::Duration::from_secs(HEAD_STALL_SECS),
                upstream::h2_send(&up, &req, &None::<Bytes>),
            )
            .await
            .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))?
        },
        "库存",
        host,
        path,
        log,
    )
    .await?;
    let (parts, body) = resp.into_parts();
    observe(host, background_accept(host).as_deref(), &parts.headers, log);
    let collected = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("收体失败({e})"))?;
    let hdrs: Vec<Vec<String>> = super::super::snapshot_headers(&parts.headers, &[]);
    Ok((parts.status.as_u16(), hdrs, collected))
}

/// 后台拉取的申请编码：按域名压缩标记申请，未知（Any）全发 br,zstd,gzip,deflate 让服务器自选；
/// 后台无客户端头可交集，按浏览器全能力申请，拿到响应后由 observe 记表。
fn background_accept(host: &str) -> Option<String> {
    crate::settings::encoding_of(host).accept_value(true, true, true, true)
}

/// 带 accept-encoding 的 builder：后台拉取统一入口，有值才写头（none/未知且不支持时不写）。
fn with_accept(mut b: http::request::Builder, host: &str) -> http::request::Builder {
    if let Some(enc) = background_accept(host) {
        b = b.header("accept-encoding", enc);
    }
    b
}

/// 观察响应头记压缩表：全发（Any）第一次拿到结论时写回 settings.json，之后按表走。
fn observe(host: &str, sent: Option<&str>, headers: &hyper::HeaderMap, log: &LogFn) {
    let got = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok());
    if crate::server::upstream::observe_encoding(host, sent, got) {
        let text = got.unwrap_or("identity");
        (log)(&format!("[压缩] {host} 实测 {text}, 已记入 settings.json"));
    }
}

/// 整包请求构造：不带 Range；编码按域名压缩标记申请（后台全能力）。
fn whole_request(
    url: &str,
    host: &str,
    conds: &[(String, String)],
) -> Result<hyper::Request<BoxBody>, String> {
    let mut b = hyper::Request::builder()
        .uri(url)
        .header("accept", "*/*")
        .header("user-agent", upstream::BROWSER_UA);
    b = with_accept(b, host);
    for (k, v) in conds {
        let name: &'static str = if k == "if-modified-since" {
            "if-modified-since"
        } else {
            "if-none-match"
        };
        b = b.header(
            name,
            hyper::header::HeaderValue::from_str(v)
                .map_err(|e| format!("条件头 {k} 构造失败: {e}"))?,
        );
    }
    b.body(upstream::empty_body())
        .map_err(|e| format!("请求构造失败({e})"))
}

fn path_of_url(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

/// 拒流重试壳：拒流时通道压着在途流在排空、等 500ms 即有空位——原通道复用重试至多 3 次，不拆通道（拆了断开整条连接的全部在途流）。
async fn retry_on_refused<T, F, Fut>(
    mut op: F,
    tag: &str,
    host: &str,
    path: &str,
    log: &LogFn,
) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let mut n = 0;
    loop {
        match op().await {
            Err(e) if e.contains("refused stream") && n < 3 => {
                n += 1;
                (log)(&format!(
                    "[{tag}] {host}{path} 上游拒流, 等 500ms 原通道重试({n}/3)"
                ));
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            other => return other,
        }
    }
}

/// H2 整单拉取 + 拒流重试（重试协议见 retry_on_refused）。
async fn fetch_retried(
    up: &crate::pool::ledger::H2Upstream,
    host: &str,
    url: &str,
    referer: Option<&str>,
    conds: &[(String, String)],
    log: &LogFn,
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    retry_on_refused(
        || fetch_bytes(up, host, log, url, referer, conds),
        "分片",
        host,
        &path_of_url(url),
        log,
    )
    .await
}

/// 拉取全程：初片探大小 → 按需开段 → 合并；响应组装在调用方，conds 空表 = 不带条件头。
async fn fetch_bytes(
    up: &crate::pool::ledger::H2Upstream,
    host: &str,
    log: &LogFn,
    url: &str,
    referer: Option<&str>,
    conds: &[(String, String)],
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    // 初片请求：按压缩标记申请 + Range 首段；防盗链域（如 pximg）带上 Referer。
    let req2 = probe_request(url, host, referer, conds)?;
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(HEAD_STALL_SECS),
        upstream::h2_send(up, &req2, &None::<Bytes>),
    )
    .await
    .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
    let (parts, body) = resp.into_parts();
    observe(
        host,
        background_accept(host).as_deref(),
        &parts.headers,
        log,
    );

    // 304：条件请求命中，原样回（空体）。
    if parts.status == StatusCode::NOT_MODIFIED {
        let hdrs = replay_headers(&parts.headers, 0);
        return Ok((StatusCode::NOT_MODIFIED.as_u16(), hdrs, Bytes::new()));
    }
    // 206：响应头免费探明总大小，按大小分流。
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
            return Ok((StatusCode::OK.as_u16(), hdrs, first));
        }
        // 大文件：头一到就开段并发，初片流继续收着当 1 号分片，两拨同跑省一段串行等待。
        let remaining = total - SEGMENT_BYTES;
        let strands = strand_count(remaining);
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
            futs.push(pull_range(
                up,
                url,
                a,
                b,
                total,
                enc.as_deref(),
                referer,
                log,
            ));
        }
        // 两拨都收完才拼；任何一段败整单败。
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
        let hdrs = replay_headers(&parts.headers, full.len());
        return Ok((StatusCode::OK.as_u16(), hdrs, Bytes::from(full)));
    }
    // 其余状态码（200 不理 Range / 404 等）：收体原样回。
    let collected = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("收体失败({e})"))?;
    let hdrs: Vec<Vec<String>> = super::super::snapshot_headers(&parts.headers, &[]);
    Ok((parts.status.as_u16(), hdrs, collected))
}

/// 逐帧收体：只设停滞界不设总时限，单帧停滞超时判装死（库存直答任务共用）。
pub(in crate::server::mitm) async fn collect_stall_bounded(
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
    let mut out = super::super::snapshot_headers(map, &["content-range", "content-length"]);
    out.push(vec!["content-length".to_string(), body_len.to_string()]);
    out
}

/// 初片请求构造（h1/h2 两路共用）：按压缩标记申请 + Range 首段、防盗链域带 Referer；conds = 浏览器条件头，库存传空表要全量 200。
fn probe_request(
    url: &str,
    host: &str,
    referer: Option<&str>,
    conds: &[(String, String)],
) -> Result<hyper::Request<BoxBody>, String> {
    let mut extra: Vec<(&'static str, hyper::header::HeaderValue)> = vec![(
        "accept",
        hyper::header::HeaderValue::from_static("*/*"),
    )];
    if let Some(enc) = background_accept(host) {
        let value = hyper::header::HeaderValue::from_str(&enc)
            .map_err(|e| format!("段压缩头构造失败: {e}"))?;
        extra.push(("accept-encoding", value));
    }
    for (k, v) in conds {
        // 名字回映到 'static 字面量（conds 只会来自这两个固定头名）。
        let name: &'static str = if k == "if-modified-since" {
            "if-modified-since"
        } else {
            "if-none-match"
        };
        extra.push((
            name,
            hyper::header::HeaderValue::from_str(v)
                .map_err(|e| format!("条件头 {k} 构造失败: {e}"))?,
        ));
    }
    if let Some(r) = referer {
        extra.push((
            "referer",
            hyper::header::HeaderValue::from_str(r)
                .map_err(|e| format!("referer 头构造失败: {e}"))?,
        ));
    }
    upstream::get_range(url, 0, SEGMENT_BYTES - 1, extra)
}

/// 段请求构造（h1/h2 两腿共用）：用初片实际编码申请（全程同编码防漂移），防盗链域带 Referer。
fn range_request(
    url: &str,
    a: u64,
    b: u64,
    enc: Option<&str>,
    referer: Option<&str>,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut extra: Vec<(&'static str, hyper::header::HeaderValue)> = vec![(
        "accept",
        hyper::header::HeaderValue::from_static("*/*"),
    )];
    if let Some(enc) = enc {
        let value = hyper::header::HeaderValue::from_str(enc)
            .map_err(|e| format!("段压缩头构造失败: {e}"))?;
        extra.push(("accept-encoding", value));
    }
    if let Some(r) = referer {
        extra.push((
            "referer",
            hyper::header::HeaderValue::from_str(r)
                .map_err(|e| format!("referer 头构造失败: {e}"))?,
        ));
    }
    upstream::get_range(url, a, b, extra)
}

/// 段响应三道校验（h1/h2 两腿共用）：必须 206、段定位与总长不漂移（防上游换版错位）、压缩与初片同锚（一致才拼得拢）。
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

/// 单段拉取失败重试一次（h1 重试即重拨新连接），两败则整批放弃。
async fn pull_range(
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
        let seg: Result<Vec<u8>, String> = async {
            // 用初片实际编码申请段，保证全程同编码；初片没压（None）则段也不申请。
            let req = range_request(url, a, b, anchor_enc, referer)?;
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
        match seg {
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
#[path = "../../../tests/server/mitm/cache/shard_fetch_tests.rs"]
mod shard_fetch_tests;

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/merge_tests.rs"]
mod assemble_tests;
