//! 总机：URL 级分诊单点，进门判一次即分流——缓存近路/302 近路/分片/下载门/直连。
use super::super::protocol::{empty_body, full_body, BoxBody};
use super::{
    download, gh_defuse, get_direct, mitm_unavailable, page_cache, redirect_memo, shard_fetch,
    UpstreamInfo,
};
use crate::util::LogFn;
use bytes::Bytes;
use http::{Method, StatusCode};

/// 简单请求判定：GET/HEAD 才有下载门/缓存语义。
fn is_simple(method: &Method) -> bool {
    matches!(method, &Method::GET | &Method::HEAD)
}

/// 遥测名单：命中不转发，本地直接 204。
pub(in crate::server::mitm) fn is_telemetry(host: &str, path: &str) -> bool {
    host == "collector.github.com"
        || host == "alive.github.com"
        || host == "ads.pixiv.net"
        || (host == "api.github.com" && path.starts_with("/_private/browser/"))
}

/// 分片名单：三域全域接管。
const SHARD_HOSTS: &[&str] = &[
    "github.githubassets.com",
    "camo.githubusercontent.com",
    "viewscreen.githubusercontent.com",
];

/// 媒体扩展名：任何域的路径以此结尾就进分片（覆盖 raw 图片、user-images 视频等）。
const MEDIA_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".mp4", ".webm", ".mov",
];

/// 分片资格：域级全域 + 任何域媒体扩展名路径（query 不算）。
pub(in crate::server::mitm) fn takes(host: &str, path_with_query: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if SHARD_HOSTS.contains(&h.as_str()) {
        return true;
    }
    let path = path_with_query.split('?').next().unwrap_or("");
    let lower = path.to_ascii_lowercase();
    MEDIA_EXTS.iter().any(|e| lower.ends_with(e))
}

/// 下载门资格：GET + 认得的 Range（bytes=A-B / A-）才归门；畸形/多段/后缀不算。
pub(in crate::server::mitm) fn wants(method: &Method, headers: &http::HeaderMap) -> bool {
    method == Method::GET
        && headers
            .get("range")
            .and_then(|v| v.to_str().ok())
            .and_then(download::parse_range)
            .is_some()
}

/// 全路由分诊：Ok = (响应, 真路由名)，包装交调用方；Err = 最终应答。
pub(super) async fn dispatch(
    log: &LogFn,
    req: &hyper::Request<hyper::body::Incoming>,
    out_body: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    info: &UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<
    (axum::response::Response<BoxBody>, &'static str),
    axum::response::Response<BoxBody>,
> {
    // 近路零：前端遥测吞掉，直接 204（体已被缓冲读干，无需排干）。
    if is_telemetry(host, path) {
        let resp = hyper::Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(empty_body())
            .unwrap();
        return Ok((resp, "telemetry"));
    }
    // 近路一：页面缓存秒答（仅 github.com GET）。
    if let Some(cached) = page_cache::cache_take(log, req, host) {
        return Ok((cached, "cache"));
    }
    // 近路二：头像 302 记忆秒答（能到这里体已被缓冲读干，无需排干）。
    if req.method() == Method::GET {
        if let Some(loc) =
            redirect_memo::cached_location(host, req.uri().path(), req.uri().query())
        {
            let resp = hyper::Response::builder()
                .status(StatusCode::FOUND)
                .header("location", loc)
                .header("cache-control", "no-cache")
                .body(full_body(Bytes::new()))
                .unwrap();
            return Ok((resp, "302memo"));
        }
    }
    // 分片：GET 且无 Range 且（资产三域 / 媒体后缀）→ 分片拉取器。
    if req.method() == Method::GET
        && !req.headers().contains_key("range")
        && takes(host, path)
    {
        let resp = shard_fetch::serve(log, req, host).await;
        return Ok((resp, "shard"));
    }
    // 下载门：GET + 认得的 Range 全归门（资格前置，与分片同构）。
    // 门内自理镜像+直连，全灭 502。
    if is_simple(out_body.method()) && wants(out_body.method(), out_body.headers()) {
        if let Some(resp) = download::enter(log, out_body, host, info).await {
            return Ok((resp, "download"));
        }
    }
    let mut resp = match get_direct(log, out_body, host, info, replay).await {
        Ok(r) => r,
        Err(e) => {
            (log)(&format!("[MITM] {host}{path} 上游失败: {e}"));
            // 受管域全在表内，系统 DNS 解不出新信息还可能给污染 IP——不问 DNS，直接兜底页。
            return Err(mitm_unavailable(
                req,
                host,
                "直连不可用, 疑似封锁窗口期, 代理正在按表自动重试。",
            ));
        }
    };
    // 风控页：4xx/5xx 先试 gh_defuse 重放。
    if is_simple(out_body.method())
        && (host == "github.com" || host == "api.github.com")
        && resp.status().as_u16() >= 400
    {
        match gh_defuse(log, host, info, out_body, replay).await {
            Ok(r) => resp = r,
            Err(e) => {
                (log)(&format!("[MITM] {host}{path} 风控页重试也失败: {e}"));
                return Err(mitm_unavailable(
                    req,
                    host,
                    "全部边缘均返回风控拦截页, 代理正在按表自动重试。",
                ));
            }
        }
    }
    Ok((resp, "direct"))
}
