//! 取：缓存主流程，对外唯一入口。分诊顺序与总机现状一致：
//! 首页骨架（keep 秒答）→ 内容五域库存直答 → 资产/媒体分片（githubassets 含库存）。
//! None = 缓存不管，总机走直连。

use super::store;
use super::fetch;
use super::takes;
use crate::util::LogFn;
use http::Method;

/// 返回值：
/// - `None` —— 缓存不管，总机走直连；
/// - `Ok((resp, route))` —— 缓存应答（命中秒回或拉取后交付）；
/// - `Err(bail)` —— 最终应答（拉取放弃的 502），不再回落直连。
pub(in crate::server::mitm) async fn get(
    log: &LogFn,
    req: &hyper::Request<hyper::body::Incoming>,
    host: &str,
    path: &str,
) -> Option<
    Result<
        (axum::response::Response<crate::server::upstream::BoxBody>, &'static str),
        axum::response::Response<crate::server::upstream::BoxBody>,
    >,
> {
    // ① 首页骨架近路（github.com 首页；准入含 host+GET+no-cache 判定）。
    if let Some(cached) = super::super::page_cache::cache_take(log, req, host) {
        return Some(Ok((cached, "cache")));
    }
    if req.method() != Method::GET || req.headers().contains_key("range") {
        return None;
    }
    // ② 表内行：先查库存命中——交回（不判过期，先顶上）+ 投邮箱给管；未命中叫存。
    if let Some(kind) = store::kind(host) {
        let url = format!("https://{host}{path}");
        if let Some((cached, at)) = store::take(&url) {
            super::cache().notify(super::Mail::Resource {
                url,
                host: host.to_string(),
                stored_at_ms: at,
            });
            let resp = super::super::page_cache::response_from_strings(
                cached.status,
                &cached.hdrs,
                cached.body,
                None,
            );
            return Some(Ok((resp, "store")));
        }
        return Some(match kind {
            store::Kind::Content => store::serve_content(log, req, host, path).await,
            store::Kind::GithubAssets => {
                let (resp, route) = fetch::serve(log, req, host).await;
                Ok((resp, route))
            }
        });
    }
    // ③ 表外媒体（viewscreen、任何域媒体后缀）：分片只拉不存，不登记、不落盘。
    if takes(host, path) {
        let (resp, route) = fetch::serve(log, req, host).await;
        return Some(Ok((resp, route)));
    }
    None
}
