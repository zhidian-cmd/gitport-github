//! 取：缓存主流程，对外唯一入口；进来的请求都已过总机缓存门与行路径限定。
//! URL 表内行先查库存命中（过期当场唤起续期/删除），未命中按行拉法叫存；表外媒体只拉不存；None = 缓存不管，总机走直连。

use super::fetch;
use super::store;
use super::takes;
use crate::server::mitm::UpstreamInfo;
use crate::server::upstream::BoxBody;
use crate::util::LogFn;
use bytes::Bytes;

/// 返回值：None = 缓存不管，总机走直连；Ok((resp, route)) = 缓存应答；Err(bail) = 最终兜底页，不再回落直连。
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
    // 清扫按需唤起：距上次超 10 分钟才真跑一轮（见 manage.rs）。
    super::manage::sweep_if_due(log);
    // URL 表：按 host 找行（行路径限定已在总机判过）；表在前、资格表在后，表内行优先于媒体后缀。
    if let Some(kind) = store::kind(host, path) {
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
                    // 图库：过期 → 旧版交回 + 唤起管问 GitHub（没失效重置时间戳 / 失效覆盖 / 没了仅删）；没过期纯交回。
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
                store::Kind::Media => {
                    // githubassets 的 immutable 图片：命中即刷新时间戳（保鲜期重新起算），永不问 GitHub、永不删。
                    store::touch(&url, host);
                }
                // 资产（Assets/Whole）：纯交回——不过期不核对，时间戳归入库与超量淘汰。
                _ => {}
            }
            let resp =
                store::response_from_strings(cached.status, &cached.hdrs, cached.body, None);
            return Some(Ok((resp, "store")));
        }
        // 未命中按拉法叫存。
        return Some(match kind {
            store::Kind::Home => {
                // 随请求行：存不能自己拉（后台无登录态），用这次请求自己的直连响应交存门检落盘，原响应照常交回。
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
            store::Kind::Media => store::serve_content(log, req, host, path).await,
            store::Kind::Whole => store::serve_whole(log, req, host, path).await,
            store::Kind::Assets => store::serve_assets(log, req, host, path).await,
        });
    }
    // 内容资格表（表外媒体）：分片只拉不存，不登记、不落盘。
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
