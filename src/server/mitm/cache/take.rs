//! 取：缓存主流程，对外唯一入口。先查 URL 表（带路径限定），再查内容资格表：
//! 表内行先查库存命中（交回 + 投邮箱给管），未命中按拉法叫存——
//! 内容域走库存直答任务、资产走分片器任务、首页随请求行借总机的直连腿拉取后落盘；
//! 表外媒体只拉不存。None = 缓存不管，总机走直连。
//!
//! 直连拉取器：随请求行（首页）未命中时，取调总机构造好的这次请求的上游形态走直连腿
//! （get_direct 全套，含 421 换线与风控页重试）——就是这次请求自己的直连，带这次请求的
//! 登录态，总机的直连腿不再重复走；别的行忽略它。

use super::fetch;
use super::store;
use super::takes;
use crate::server::mitm::UpstreamInfo;
use crate::server::upstream::BoxBody;
use crate::util::LogFn;
use bytes::Bytes;
use http::Method;

/// 首页行的路径限定：恰好 `/` 且无查询串。"精确 URL"按字面执行——
/// 只有 `https://github.com/` 一个，带查询串的变体和其余路径都不缓存。
fn is_home_exact(uri: &http::Uri) -> bool {
    (uri.path() == "/" || uri.path().is_empty()) && uri.query().is_none()
}

/// 返回值：
/// - `None` —— 缓存不管，总机走直连；
/// - `Ok((resp, route))` —— 缓存应答（命中秒回或拉取后交付）；
/// - `Err(bail)` —— 最终应答（拉取放弃/直连不可用的兜底页），不再回落直连。
#[allow(clippy::too_many_arguments)]
pub(in crate::server::mitm) async fn get(
    log: &LogFn,
    req: &hyper::Request<hyper::body::Incoming>,
    out_body: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    info: &UpstreamInfo,
    replay: &Option<Bytes>,
) -> Option<
    Result<
        (axum::response::Response<BoxBody>, &'static str),
        axum::response::Response<BoxBody>,
    >,
> {
    // ⓪ 只有 GET 且不带 Range 有缓存语义（HEAD/Range 一律不管）。
    if req.method() != Method::GET || req.headers().contains_key("range") {
        return None;
    }
    // ① URL 表：按 host 找行，再按行的路径限定比 URL（首页行恰好 / 无查询串，其余行全域）。
    //    表在前、资格表在后：首页不在三域也没有媒体后缀，先看资格表会被挡成"不管"。
    if let Some(kind) = store::kind(host) {
        if host == "github.com" && !is_home_exact(req.uri()) {
            return None; // 路径限定不匹配当没命中：github.com 非首页路径不缓存，走直连
        }
        let url = format!("https://{host}{path}");
        // 表内行统一先查库存：交回（取不判过期，先顶上）+ 投邮箱给管。
        if let Some((cached, at)) = store::take(&url) {
            match kind {
                store::Kind::Home => {
                    super::cache().notify(super::Mail::Home {
                        url,
                        stored_at_ms: at,
                    });
                }
                _ => {
                    // 续期凭证就在条目头快照里，投邮箱时顺带挑出来给管。
                    super::cache().notify(super::Mail::Resource {
                        url,
                        host: host.to_string(),
                        stored_at_ms: at,
                        etag: store::header_of(&cached.hdrs, "etag"),
                        last_modified: store::header_of(&cached.hdrs, "last-modified"),
                    });
                }
            }
            let resp =
                store::response_from_strings(cached.status, &cached.hdrs, cached.body, None);
            return Some(Ok((resp, "store")));
        }
        // 未命中按拉法叫存。
        return Some(match kind {
            store::Kind::Home => {
                // 随请求行：存不能自己拉（后台没有登录态）——用这次请求自己的直连响应。
                // 响应交存门检落盘（原响应照常交回）；直连失败照直连腿语义回兜底页。
                let resp = match super::super::switchboard::direct_full(
                    log,
                    req,
                    out_body,
                    host,
                    path,
                    info,
                    replay,
                )
                .await
                {
                    Ok(r) => r,
                    Err(bail) => return Some(Err(bail)),
                };
                Ok((
                    store::store_home_response(&url, host, log, resp).await,
                    "direct",
                ))
            }
            store::Kind::Content => store::serve_content(log, req, host, path).await,
            store::Kind::Whole => store::serve_whole(log, req, host, path).await,
            store::Kind::Assets => store::serve_assets(log, req, host, path).await,
        });
    }
    // ② 内容资格表（表外媒体：任何域媒体后缀）：分片只拉不存，不登记、不落盘。
    if takes(path) {
        return Some(match fetch::pull(log, req, host).await {
            Ok((st, hdrs, body)) => Ok((
                store::response_from_strings(st, &hdrs, body, None),
                "shard",
            )),
            Err(e) => {
                (log)(&format!("[分片] {host}{path} 拉取放弃({e})"));
                Err(super::super::plain_502())
            }
        });
    }
    None
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/take.rs"]
mod take_tests;
