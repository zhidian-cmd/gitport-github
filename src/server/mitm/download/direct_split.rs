//! 段请求模板与直连段拉取：download 内部的公共底座。
//! 旧的多段直连切片入口已删除——四类媒体统一走 gate/pool/dispatcher，失败由总机单流兜底，
//! 不再单独探一次大小、切多段。
use super::super::super::{
    protocol::{self, BoxBody},
    upstream,
};
use super::merge;
use bytes::Bytes;
use crate::util::LogFn;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use std::time::Duration;

/// 段响应头预算 8s：防上游装死。
const SEG_HEAD_BUDGET: Duration = Duration::from_secs(8);

/// 段请求模板：原 method/uri/headers，每次重建干净 GET。
#[derive(Clone)]
pub(super) struct Tpl {
    pub(super) method: Method,
    pub(super) uri: http::Uri,
    pub(super) headers: HeaderMap,
}

impl Tpl {
    pub(super) fn of(out: &hyper::Request<BoxBody>) -> Self {
        Tpl {
            method: out.method().clone(),
            uri: out.uri().clone(),
            headers: out.headers().clone(),
        }
    }

    /// [s,e) → Range: bytes=s-(e-1)；URL/凭据头原样，剥段语义头与逐跳头。
    pub(super) fn build(&self, s: u64, e: u64) -> Result<hyper::Request<BoxBody>, String> {
        let mut b = hyper::Request::builder()
            .method(self.method.clone())
            .uri(self.uri.clone());
        for (k, v) in self.headers.iter() {
            if skip_request_header(k.as_str()) {
                continue;
            }
            b = b.header(k.clone(), v.clone());
        }
        let range =
            HeaderValue::from_str(&format!("bytes={s}-{}", e - 1)).map_err(|err| err.to_string())?;
        b = b.header(http::header::RANGE, range);
        b.body(protocol::empty_body()).map_err(|err| err.to_string())
    }
}

/// 段请求头过滤：剥 Range/逐跳/条件头；accept-encoding 透传（按压缩流切）。
fn skip_request_header(k: &str) -> bool {
    matches!(
        k,
        "range"
            | "if-range"
            | "if-none-match"
            | "if-modified-since"
            | "connection"
            | "proxy-connection"
            | "transfer-encoding"
            | "content-length"
            | "content-type"
            | "upgrade"
            | "te"
            | "trailer"
    )
}

/// 响应头过滤（镜像/直连共用）：剥 Range 语义头与逐跳头。
pub(super) fn skip_response_header(k: &str) -> bool {
    matches!(
        k,
        "content-range"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
    )
}

/// 把上游响应头复制到交付响应：剥 Range/逐跳头。
/// pool 的 200 与派发器的 206 共用这一份，加删过滤规则只改这里。
pub(super) fn copy_response_headers(
    mut builder: http::response::Builder,
    headers: &HeaderMap,
) -> http::response::Builder {
    for (k, v) in headers.iter() {
        if skip_response_header(k.as_str()) {
            continue;
        }
        builder = builder.header(k.clone(), v.clone());
    }
    builder
}

/// 直连段拉取：发 206、校验区间边界，返回响应体与头。
/// 3xx 跟一跳：按 Location 的新 host 向直连通道池要通道，带原 Range 重发。
pub(super) async fn fetch_segment(
    up: &upstream::H2Upstream,
    tpl: &Tpl,
    s: u64,
    e: u64,
    log: &LogFn,
) -> Result<(BoxBody, HeaderMap), String> {
    let req = tpl.build(s, e)?;
    let mut resp = tokio::time::timeout(SEG_HEAD_BUDGET, upstream::h2_send(up, &req, &None::<Bytes>))
        .await
        .map_err(|_| "段响应头超时".to_string())??;

    // release 附件固定从 github.com 302 到 release-assets，必须跟一跳才拿得到 206。
    // 现有 up 绑的是原 host（authority 取请求 URI），不能复用，按新 host 向池要一条。
    if resp.status().is_redirection() {
        let loc = resp
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| format!("段回 {} 但无 Location", resp.status()))?;
        let uri: http::Uri = loc
            .parse()
            .map_err(|_| format!("段跳转 URI 非法: {loc}"))?;
        let next_host = uri
            .host()
            .map(str::to_string)
            .ok_or_else(|| "段跳转 URI 缺 host".to_string())?;
        (log)(&format!("[直连段] 跳转到 {next_host}, 向池要通道重发"));
        let (up2, _) = crate::pool::get_or_build(&next_host, log).await?;
        // 新 URI + 原请求头（去逐跳/凭据），Range 保持本段区间。
        let mut req2 = hyper::Request::builder()
            .method(tpl.method.clone())
            .uri(uri)
            .body(protocol::empty_body())
            .map_err(|err| err.to_string())?;
        for (k, v) in req.headers() {
            if k.as_str().eq_ignore_ascii_case("host") {
                continue;
            }
            req2.headers_mut().insert(k.clone(), v.clone());
        }
        resp = tokio::time::timeout(
            SEG_HEAD_BUDGET,
            upstream::h2_send(&up2, &req2, &None::<Bytes>),
        )
        .await
        .map_err(|_| "段跳转后响应头超时".to_string())??;
        // 诊断：跳转后拿到的状态码与长度头，确认重发是否真是目标区间。
        (log)(&format!(
            "[段跳转] {next_host} 回 {} content-range={:?} content-length={:?}",
            resp.status(),
            resp.headers().get("content-range").and_then(|v| v.to_str().ok()),
            resp.headers().get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()),
        ));
    }

    if resp.status() != StatusCode::PARTIAL_CONTENT {
        return Err(format!("段回 {}", resp.status()));
    }
    check_segment_bounds(
        resp.headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        s,
        e,
    )?;
    let (parts, body) = resp.into_parts();
    Ok((body, parts.headers))
}

/// 206 段边界校验：起点走 merge::check_segment_start，终点不越界。
fn check_segment_bounds(cr: Option<&str>, start: u64, e: u64) -> Result<(), String> {
    merge::check_segment_start(cr, start)?;
    if merge::content_range_end(cr).is_some_and(|end| end >= e) {
        return Err(format!("段终点越界: 要 <= {}, 拿到 {cr:?}", e - 1));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/direct_split.rs"]
mod tests;
