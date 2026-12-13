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
    // ② 内容五域库存直答（图片/内容；githubassets 由③的分片器内部接管）。
    if matches!(store::kind(host), Some(store::Kind::Content)) {
        return Some(store::serve_content(log, req, host, path).await);
    }
    // ③ 资产/媒体分片：域级全域 + 任何域媒体后缀（githubassets 命中库存记 store）。
    if store::kind(host).is_some() || takes(host, path) {
        let (resp, route) = fetch::serve(log, req, host).await;
        return Some(Ok((resp, route)));
    }
    None
}
