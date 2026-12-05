//! 发报员：下载腿的发报与收报——请求构造、响应校验、通道收发与跟跳、诊断快照。
//! 纯"线上协议"件：URL 构造暂问机器人（⑥收拢后改问镜像手册），不碰通道架户口。

use super::legs;
use super::mirror;
use super::range;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream::{self, stream_on_h1, BROWSER_UA as MIRROR_UA};
use crate::util::LogFn;
use http_body_util::BodyExt;
use std::time::Duration;

/// 镜像响应头预算 5s，体流式。
pub(super) const MIRROR_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// 非 3xx、非 HTML；带 Range 必须 206，304 放行。
pub(in crate::server::mitm) fn validate_mirror_response(
    had_range: bool,
    status: u16,
    content_type: &str,
) -> Result<(), String> {
    if status == 304 {
        return Ok(());
    }
    let ct = content_type.to_lowercase();
    if had_range && status != 206 {
        return Err(format!("状态 {status}(请求带 Range, 未回 206)"));
    }
    if status >= 300 || ct.contains("text/html") {
        return Err(format!("状态 {status}"));
    }
    Ok(())
}

/// 单流 206 校验：起点错位或未请求 Range 却回 206，视为该腿失败。
/// 区间与 Content-Range 解析一律用 Range 尺子的唯一实现。
pub(in crate::server::mitm) fn stream_start_mismatch(
    req_range: Option<&str>,
    resp: &hyper::Response<BoxBody>,
) -> Option<String> {
    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
        return None; // 200/304 等照旧走各自校验
    }
    // 未带 Range 却回 206 = 静默截断，按失败处理。
    let Some(range_v) = req_range else {
        return Some("未请求 Range 却回 206".to_string());
    };
    let Some((want, _)) = range::parse_range(range_v) else {
        return None; // 请求 Range 畸形：不替客户端判死，交上游语义
    };
    let cr = resp.headers().get("content-range").and_then(|v| v.to_str().ok());
    match cr.and_then(range::parse_content_range) {
        Some((Some(got), _, _)) if got == want => None,
        Some((Some(got), _, _)) => Some(format!("206 起点不符: 要 {want}, 拿到 {got}")),
        _ => Some("206 缺 Content-Range".to_string()),
    }
}

/// 按 URL 构造上游请求：剥身份头/代理头、注入镜像 UA（跟跳与镜像共用）。
pub(in crate::server::mitm) fn request_for_url(
    out: &hyper::Request<BoxBody>,
    url: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut builder = hyper::Request::builder().method(out.method()).uri(url);
    for (k, v) in out.headers() {
        let low = k.as_str().to_lowercase();
        if upstream::is_hop_by_hop(&low)
            || matches!(
                low.as_str(),
                "cookie"
                    | "authorization"
                    | "proxy-authorization"
                    | "host"
                    | "referer"
                    | "user-agent"
            )
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    // 统一注入镜像 UA，防追加出两个 UA。
    builder = builder.header(
        http::header::USER_AGENT,
        http::HeaderValue::from_static(MIRROR_UA),
    );
    // h1.1 裸 SendRequest 不自动生成 Host（legacy client 才会）：按目标 URL
    // 显式注入。缺 Host 时 CF 直接 400、github.com 301 重定向回原 URL 死循环。
    if let Some(host) = url
        .split_once("://")
        .map(|(_, r)| r)
        .and_then(|r| r.split('/').next())
    {
        builder = builder.header(http::header::HOST, host);
    }
    builder
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())
}

/// 诊断用：请求行 + 头快照（值截 50 字符）。
fn req_dump(req: &hyper::Request<BoxBody>) -> String {
    let hs: Vec<String> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}={}",
                String::from_utf8_lossy(v.as_bytes()).chars().take(50).collect::<String>()
            )
        })
        .collect();
    format!("{} {} H[{}]", req.method(), req.uri().host().unwrap_or("?"), hs.join(","))
}

/// 诊断用：响应体前 150 字符。
async fn body_snap(mut body: BoxBody) -> String {
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        match body.frame().await {
            Some(Ok(f)) => {
                if let Some(d) = f.data_ref() {
                    buf.extend_from_slice(d);
                    if buf.len() >= 150 {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).chars().take(150).collect()
}

/// URL 的 scheme://host 部分。
fn origin_of(url: &str) -> Option<&str> {
    let start = url.find("://")? + 3;
    let end = start + url[start..].find('/')?;
    Some(&url[..end])
}

/// 跳转地址解析：绝对 URL 原样用，相对路径贴到当前地址的 origin。
fn resolve_location(base: &str, loc: &str) -> Result<String, String> {
    let loc = loc.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    origin_of(base)
        .map(|o| format!("{o}{loc}"))
        .ok_or_else(|| format!("无法解析跳转地址: {loc}"))
}

/// 跳转地址里的 host（小写）。
fn host_of(url: &str) -> Result<String, String> {
    let o = origin_of(url).ok_or_else(|| format!("跳转地址无 host: {url}"))?;
    Ok(o.split_once("://").unwrap().1.to_lowercase())
}

/// 镜像同站跟跳上限：CF 类镜像把未编码路径 307 到规范编码路径，跟一次即成。
const MIRROR_MAX_HOPS: usize = 1;
/// 直连腿跟跳上限。
const MAX_REDIRECTS: usize = 3;

/// 腿失败：Dead = 连接/协议层坏（通道判失效）；Kick = 镜像甩单（跨站跳转，完整目标随附）。
pub(crate) enum LegFail {
    Dead(String),
    Kick(String),
}

impl std::fmt::Display for LegFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LegFail::Dead(e) => write!(f, "{e}"),
            LegFail::Kick(url) => write!(f, "甩单回答: 去 {url}"),
        }
    }
}

/// 镜像跳转解析结局：同站目标照跟 / 跨站甩单如实回报（跟不跟归门定）/ 解析不了。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Redirect {
    Same(String),
    Kick(String),
    Bad(String),
}

/// 镜像跳转解析：相对路径贴到当前 origin；绝对 URL 同 host = 同站照跟，
/// 换 host = 镜像把我们甩给别人——这是条回答不是故障，完整目标交上去。
fn same_site_redirect(cur: &str, loc: &str) -> Redirect {
    let loc = loc.trim();
    let Ok(cur_host) = host_of(cur) else {
        return Redirect::Bad(format!("当前地址无 host: {cur}"));
    };
    if loc.starts_with("http://") || loc.starts_with("https://") {
        let target = loc.to_string();
        return match host_of(&target) {
            Ok(h) if h == cur_host => Redirect::Same(target),
            Ok(_) => Redirect::Kick(target),
            Err(e) => Redirect::Bad(e),
        };
    }
    if !loc.starts_with('/') {
        return Redirect::Bad(format!("不认的相对跳转 {loc}"));
    }
    match origin_of(cur) {
        Some(o) => Redirect::Same(format!("{o}{loc}")),
        None => Redirect::Bad(format!("当前地址无 origin: {cur}")),
    }
}

/// 在通道上发请求（真实请求/零字节探测共用）：镜像 3xx 跟 1 跳、直连跟 3 跳，返回 (响应, 跟跳终点)。
/// 镜像跨站跳转不判死：作为甩单回答（Kick）交门记账裁决。
pub(crate) async fn fetch_on_chan(
    ch: &mut Channel,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Result<(hyper::Response<BoxBody>, Option<String>), LegFail> {
    let had_range = out.headers().get("range").is_some();
    if let Some(m) = &ch.name {
        let mut cur = mirror::mirror_url(m, orig_url);
        let mut hops = 0usize;
        loop {
            let req = request_for_url(out, &cur).map_err(LegFail::Dead)?;
            let dump = req_dump(&req);
            let resp = match stream_on_h1(&mut ch.up, req, MIRROR_HEAD_TIMEOUT).await {
                Ok(r) => r,
                Err(e) => return Err(LegFail::Dead(format!("{e}; 请求[{dump}]"))),
            };
            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        LegFail::Dead(format!("状态 {} 缺 location", resp.status()))
                    })?;
                match same_site_redirect(&cur, loc) {
                    Redirect::Same(next) => {
                        hops += 1;
                        if hops > MIRROR_MAX_HOPS {
                            return Err(LegFail::Dead(format!(
                                "镜像跟跳超限({MIRROR_MAX_HOPS}), 终点 {next}"
                            )));
                        }
                        (log)(&format!(
                            "[优选] 镜像跟跳 {} -> {} (第 {hops} 跳)",
                            resp.status(),
                            host_of(&next).unwrap_or_else(|_| next.clone())
                        ));
                        cur = next;
                        continue;
                    }
                    Redirect::Kick(target) => return Err(LegFail::Kick(target)),
                    Redirect::Bad(e) => return Err(LegFail::Dead(e)),
                }
            }
            if let Err(e) = validate_leg(had_range, &resp, out) {
                // 诊断：带请求头快照与响应片段（失败腿随即淘汰，连接毒化无妨）。
                let (parts, body) = resp.into_parts();
                let mut snap = format!("{} H[", parts.status);
                for (k, v) in parts.headers.iter() {
                    snap.push_str(&format!(
                        "{k}={},",
                        String::from_utf8_lossy(v.as_bytes()).chars().take(40).collect::<String>()
                    ));
                }
                snap.push(' ');
                snap.push_str(&body_snap(body).await);
                return Err(LegFail::Dead(format!("{e}; 请求[{dump}] 响应[{snap}]")));
            }
            return Ok((resp, None));
        }
    }
    // 直连通道：从起点（登记过的跳终点或原 URL）出发，3xx 手动跟跳。
    let mut cur_url = ch.resolved.clone().unwrap_or_else(|| orig_url.to_string());
    let mut hops = 0usize;
    // 跳转入口不接 Range：github.com /releases/download 带 Range 直接 400，
    // 剥掉重发一次拿 302；跟到落点后照常带 Range、照常校验 206。
    let mut entry_range_stripped = false;
    loop {
        let mut req = request_for_url(out, &cur_url).map_err(LegFail::Dead)?;
        if entry_range_stripped {
            req.headers_mut().remove(http::header::RANGE);
        }
        let resp = stream_on_h1(&mut ch.up, req, MIRROR_HEAD_TIMEOUT)
            .await
            .map_err(LegFail::Dead)?;
        if resp.status() == http::StatusCode::BAD_REQUEST
            && had_range
            && hops == 0
            && !entry_range_stripped
        {
            entry_range_stripped = true;
            (log)(&format!("[优选] 直连入口拒 Range(400), 剥 Range 重试 {cur_url}"));
            continue;
        }
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    LegFail::Dead(format!("状态 {} 缺 location", resp.status()))
                })?;
            if hops >= MAX_REDIRECTS {
                return Err(LegFail::Dead(format!(
                    "跟跳超限({MAX_REDIRECTS} 跳, 终点 {cur_url})"
                )));
            }
            let next = resolve_location(&cur_url, loc).map_err(LegFail::Dead)?;
            let target = host_of(&next).map_err(LegFail::Dead)?;
            let mut hop_ch = legs::direct_h1_rally(orig_url, &target, 1, legs::BUILD_WINDOW, log)
                .await
                .pop()
                .ok_or_else(|| LegFail::Dead(format!("{target} 跟跳建腿失败")))?;
            std::mem::swap(&mut ch.up, &mut hop_ch.up); // 换上跟跳新连接，旧连接随 Drop 断开
            hops += 1;
            (log)(&format!("[优选] 直连跟跳 {} -> {target} (第 {hops} 跳)", resp.status()));
            cur_url = next;
            continue;
        }
        validate_leg(had_range, &resp, out).map_err(LegFail::Dead)?;
        let upd = if hops > 0 || ch.resolved.as_deref() != Some(cur_url.as_str()) {
            Some(cur_url)
        } else {
            None
        };
        return Ok((resp, upd));
    }
}

/// 腿响应校验：非 3xx、非 HTML；带 Range 必须 206 且起点对得上请求。
fn validate_leg(
    had_range: bool,
    resp: &hyper::Response<BoxBody>,
    out: &hyper::Request<BoxBody>,
) -> Result<(), String> {
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    validate_mirror_response(had_range, resp.status().as_u16(), ct)?;
    let req_range = out
        .headers()
        .get("range")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Some(e) = stream_start_mismatch(req_range.as_deref(), resp) {
        return Err(e);
    }
    Ok(())
}

use super::rack::Channel;

#[cfg(test)]
#[path = "../../../tests/server/mitm/wire.rs"]
mod tests;
