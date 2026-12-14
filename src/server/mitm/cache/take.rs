//! 取：缓存主流程，对外唯一入口。进到这里的请求都已过总机缓存门（GET、无 Range、
//! 无 no-cache）和各行路径限定（github.com 恰好 /、viewscreen 资产后缀——判定在总机）。
//! 先查 URL 表：表内行先查库存命中（交回；过期当场唤起存的续期/删除），未命中按拉法叫存——
//! 内容域走库存直答任务、资产走分片器任务、viewscreen 走整包直答任务、首页随请求行
//! 借总机的直连腿拉取后落盘；表外媒体只拉不存。None = 缓存不管，总机走直连。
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
    // ⓪ 清扫按需唤起：距上次超 10 分钟才真跑一轮（节流，见 manage.rs）。
    super::manage::sweep_if_due(log);
    // ① URL 表：按 host 找行。行路径限定已在总机缓存门判过（cache_row_open），
    //    进到这里的表内行都是匹配的。表在前、资格表在后：表内行优先于媒体后缀。
    if let Some(kind) = store::kind(host) {
        let url = format!("https://{host}{path}");
        // 表内行统一先查库存：旧版先交回顶上（不管新旧），过期再唤起对应处理。
        if let Some((cached, ts)) = store::take(&url) {
            let expired = store::is_expired(host, ts, crate::util::now_ms());
            match kind {
                store::Kind::Home => {
                    // 首页：时间戳超 7 天 = 过期 → 删条目（仅删除，下次随请求拿新），旧版交回。
                    if expired {
                        store::remove(&url, "github.com");
                        (log)("[缓存] 首页快照过期, 删除条目, 下次访问随请求存新");
                    }
                    // 没过期：纯交回（固定 7 天换新，命中不刷新时间戳）。
                }
                store::Kind::Content => {
                    // 图库：时间戳超 24h = 过期（本地算术）→ 旧版交回 + 唤起管问 GitHub
                    // 失效没失效（没失效重置时间戳 / 失效覆盖 / 没了仅删）。没过期纯交回。
                    if expired {
                        (log)(&format!("[库存] {url} 已过期, 后台问 GitHub 核对"));
                        store::revalidate(
                            &url,
                            host,
                            store::header_of(&cached.hdrs, "etag"),
                            store::header_of(&cached.hdrs, "last-modified"),
                            log,
                        );
                    }
                }
                // 资产（Assets/Whole）：纯交回——不过期、不核对时间戳，
                // 时间戳归入库与超量淘汰（存唤起管接口二）。
                _ => {}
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
