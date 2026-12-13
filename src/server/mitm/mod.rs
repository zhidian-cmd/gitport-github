//! MITM 代理主体：池内域名本地终结 TLS、解密后请求收发与黑洞看门狗；分诊见 switchboard 总机。
use super::upstream::{self, BoxBody, Incoming};
use crate::certgen::Authority;
use crate::config;
use crate::pool;
use crate::util::LogFn;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use hyper_util::rt::TokioExecutor;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

 mod defuse;
 mod shard_fetch;
pub(crate) mod download;
mod entry;
mod mirror_discover;
 mod page_cache;
mod store;
 mod switchboard;
pub(crate) mod quiet;
mod redirect_memo;

// 平铺导出：镜像注册的用法试探入口。
pub(crate) use mirror_discover::discover_template;
use defuse::gh_defuse;

pub fn mitm_scope(authority: Option<&Arc<Authority>>, host: &str) -> bool {
    if authority.is_none() || !crate::settings::mitm() {
        return false;
    }
    crate::pool::route::is_managed(host)
}
pub async fn handle_connect_mitm<S>(
    srv: &crate::server::ProxyServer,
    mut client: S,
    host: &str,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    let Some(authority) = &srv.authority else {
        return;
    };
    let acceptor = crate::certgen::tls_acceptor_of(authority);
    let accept = tokio::time::timeout(
        Duration::from_secs(15),
        tokio_boring::accept(&acceptor, client),
    )
    .await;
    let Ok(Ok(tls)) = accept else {
        (srv.log)(&format!("[MITM] {host} 客户端握手失败"));
        return;
    };
    let alpn = tls
        .ssl()
        .selected_alpn_protocol()
        .map(|p| p.to_vec())
        .unwrap_or_default();
    let log = srv.log.clone();
    let svc = hyper::service::service_fn(move |req| {
        let log = log.clone();
        async move { Ok::<_, std::convert::Infallible>(proxy_http(log, req).await) }
    });
    let result = if alpn == b"h2" {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            // h2 窗口顶到 2^31−1（默认 64KB 会把上百流压成按 RTT 串行）；背压靠 release_capacity。
            .initial_stream_window_size(i32::MAX as u32) // 流级顶格
            .initial_connection_window_size(i32::MAX as u32) // 连接级顶格（所有流共享）
            .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
            .await
    } else {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
            .await
    };
    if let Err(e) = result {
        let msg = e.to_string();
        // 浏览器掐断连接不刷屏；协议类错误保留。
        let benign = msg.contains("connection error")
            || e.is_incomplete_message()
            || e.is_closed()
            || e.is_body_write_aborted();
        // h1 写体失败归客户端断开，同 host 只留首条。
        if client_gone_text(&msg) {
            if quiet::first_time("client-gone", host) {
                (srv.log)(&format!("[MITM] {host} 客户端已断开"));
            }
        } else if !benign {
            (srv.log)(&format!("[MITM] {host} 服务层错误: {e}"));
        }
    }
}

/// 客户端提前断开的文案：只认这几类，避免吞掉真故障。
fn client_gone_text(msg: &str) -> bool {
    msg.contains("error writing a body to connection")
        || msg.contains("broken pipe")
        || msg.contains("connection reset")
        || msg.contains("connection closed")
}
/// 实际命中的上游 IP（回填 X-GitPort-Upstream）；单写者，收尾读一次。
pub(super) type UpstreamInfo = Arc<Mutex<String>>;

#[derive(Clone)]
pub(super) struct PeekRaw(pub Vec<Bytes>);
/// 代理主体：TLS 拆封后的收发——受管域检查、请求整形、读体缓冲、流式直通；
/// 分诊（缓存/302/分片/下载门/直连）全在 switchboard 总机，这里不含任何"归谁"判断。
async fn proxy_http(
    log: LogFn,
    mut req: hyper::Request<Incoming>,
) -> axum::response::Response<BoxBody> {
    // h2 用 :authority；隧道内 h1 origin-form 无 host，回退 Host 头。
    let mut host = {
        let from_uri = crate::server::host_only(req.uri().host().unwrap_or("")).to_lowercase();
        if from_uri.is_empty() {
            req.headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(|h| crate::server::host_only(h).to_lowercase())
                .unwrap_or_default()
        } else {
            from_uri
        }
    };
    // 隧道内 host 自报：不复核可换 Host 探内网/泄露会话头。
    if !crate::pool::route::is_managed(&host) {
        (log)(&format!("[拒绝] {host} 非受管域名, 不做开放转发(仅加速 GitHub 系)"));
        return plain_502();
    }
    // 主站 /zip/refs/... 死路径：内部按 codeload 转发，不回 3xx。
    if let Some(alias) = codeload_alias_host(&host, req.uri().path()) {
        host = alias.to_string();
        if let Some(v) = req.headers_mut().get_mut(http::header::HOST) {
            *v = HeaderValue::from_static("codeload.github.com");
        }
    }
    let info = UpstreamInfo::default();
    // 页面缓存/302 记忆/分片/下载门/直连的分诊全在 switchboard 总机。
    let Ok(out) = upstream::upstream_request(&req, &host) else {
        return mitm_unavailable(&req, &host, "上游请求构造失败, 代理正在按表自动重试。");
    };

    let path = path_of(req.uri());
    // git 智能协议 POST 与声明超限转流式（缓冲 >1MB 必 502）。
    let mut streaming_reason = stream_decision(req.method(), &path, declared_content_len(&req));
    let mut overflow_prefix: Option<Vec<u8>> = None;
    let mut replay: Option<Bytes> = None;
    if streaming_reason.is_none() {
        let mut buf = Vec::new();
        let limit = upstream::MAX_REPLAY_BODY + 1;
        while let Some(frame) = http_body_util::BodyExt::frame(req.body_mut()).await {
            match frame {
                Ok(f) => {
                    if let Ok(data) = f.into_data() {
                        buf.extend_from_slice(&data);
                        if buf.len() > limit {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        if buf.len() > upstream::MAX_REPLAY_BODY {
            streaming_reason = Some("实际超限(缓冲转流式)");
            overflow_prefix = Some(buf);
        } else if !buf.is_empty() {
            replay = Some(Bytes::from(buf));
        }
    }
    if let Some(reason) = streaming_reason {
        let body = match overflow_prefix {
            Some(prefix) => {
                upstream::prepend_body(vec![Bytes::from(prefix)], incoming_to_body(req.into_body()))
            }
            None => incoming_to_body(req.into_body()),
        };
        return stream_passthrough(&log, &out, &host, &info, body, reason).await;
    }
    let out_body = match &replay {
        Some(b) => out.map(|_| upstream::full_body(b.clone())),
        None => out,
    };
    // 分诊全在 switchboard（政策单点）；路由名随响应返回，统一包一次诊断头。
    let (resp, route) =
        match switchboard::dispatch(&log, &req, &out_body, &host, &path, &info, &replay).await {
            Ok(v) => v,
            Err(bail) => {
                (log)(&format!(
                    "[请求] {host}{path} -> {} (不可用兜底)",
                    bail.status()
                ));
                return bail;
            }
        };
    // 写操作成功后缓存失效：内存同步清，磁盘交管家线程。
    if host == "github.com"
        && matches!(
            req.method(),
            &Method::POST | &Method::PUT | &Method::DELETE | &Method::PATCH
        )
        && (resp.status().is_success() || resp.status().is_redirection())
    {
        page_cache::invalidate_after_write(&log, &host, req.uri().path());
    }
    // 存路由由 page_cache 内部判定。
    let mut resp = page_cache::cache_put(&log, &req, &host, resp).await;
    // codeload 3xx 一律禁缓存（no-store）。
    if host == "codeload.github.com" && resp.status().is_redirection() {
        resp.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    write_upstream(&log, resp, route, &info, &host, &path, req.method() == &Method::GET)
}
/// 只在 github.com 认 codeload 别名死路径（/owner/repo/(zip|tar.gz)/refs/... 规范路径
/// 只在 codeload 存在，出现在主站一律甩给 codeload 应答）。
fn codeload_alias_host(host: &str, path: &str) -> Option<&'static str> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    (host == "github.com"
        && segs.len() >= 4
        && matches!(segs[2], "zip" | "tar.gz")
        && segs[3] == "refs")
    .then_some("codeload.github.com")
}

fn stream_decision(method: &Method, path: &str, declared_len: Option<u64>) -> Option<&'static str> {
    if *method == Method::GET || *method == Method::HEAD {
        return None;
    }
    if *method == Method::POST
        && (path.ends_with("/git-receive-pack") || path.ends_with("/git-upload-pack"))
    {
        return Some("git 智能协议");
    }
    if declared_len.is_some_and(|n| n as usize > upstream::MAX_REPLAY_BODY) {
        return Some("声明超限");
    }
    None
}
fn declared_content_len(req: &hyper::Request<Incoming>) -> Option<u64> {
    req.headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
}
fn incoming_to_body(body: Incoming) -> BoxBody {
    BoxBody::new(body.map_err(std::io::Error::other))
}
fn plain_502() -> axum::response::Response<BoxBody> {
    axum::response::Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(upstream::full_body(Bytes::from_static(
            b"upstream unavailable",
        )))
        .unwrap()
}
/// HeaderMap → `[[名, 值]]` 快照：set-cookie 恒剔除（缓存元数据不带会话凭据），extra 追加剔除。
pub(super) fn snapshot_headers(
    map: &hyper::HeaderMap,
    extra_exclude: &[&str],
) -> Vec<Vec<String>> {
    map.iter()
        .filter(|(k, _)| {
            !k.as_str().eq_ignore_ascii_case("set-cookie")
                && !extra_exclude
                    .iter()
                    .any(|x| k.as_str().eq_ignore_ascii_case(x))
        })
        .map(|(k, v)| vec![k.as_str().to_string(), v.to_str().unwrap_or("").to_string()])
        .collect()
}
/// 流式直通：边收边泵，响应头即交付；泵失败不覆盖已交付响应。
async fn stream_passthrough(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    info: &UpstreamInfo,
    body: BoxBody,
    reason: &str,
) -> axum::response::Response<BoxBody> {
    let path = path_of(out.uri());
    let t0 = Instant::now();
    let mut body = Some(body);
    let ips = pool::route::dial_targets(host)
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.ip)
        .collect::<Vec<_>>();
    let (fut, send, guard, up) = 'conn: {
        let cached = crate::pool::ledger::cached_h2_in(&ips);
        if let Some(up) = cached {
            match upstream::h2_open_stream(&up, out, false).await {
                Ok((fut, send, guard)) => break 'conn (fut, send, guard, up),
                Err(e) => {
                    crate::pool::ledger::drop_h2_id(&up.ip, up.id);
                    (log)(&format!("[流式] {host}{path} 缓存连接失效({e}), 新拨重试"));
                }
            }
        }
        // 缓存腿开流失败必须全新拨号（body 无副本）。
        match crate::robot::dial_upstream(host, log).await {
            Ok(up) => match upstream::h2_open_stream(&up, out, false).await {
                Ok((fut, send, guard)) => break 'conn (fut, send, guard, up),
                Err(e) => {
                    crate::pool::ledger::drop_h2_id(&up.ip, up.id);
                    (log)(&format!("[流式] {host}{path} 新拨连接握手即死({e})"));
                }
            },
            Err(e) => (log)(&format!("[流式] {host}{path} 拨号失败: {e}")),
        }
        (log)(&format!("[流式] {host}{path} 两条连接腿均失败, 放弃"));
        return plain_502();
    };
    let pump = body
        .take()
        .map(|b| upstream::h2_spawn_pump(send, b, log.clone()));
    let timed = tokio::time::timeout(
        std::time::Duration::from_secs(upstream::STREAM_HEAD_BUDGET_SECS),
        upstream::h2_recv_response(fut, guard),
    )
    .await;
    match timed {
        Ok(Ok(resp)) => {
            *info.lock().unwrap() = up.ip.clone();
            pool::cursor_note(host, &up.ip, true);
            (log)(&format!(
                "[流式] {host}{path} 直通({reason}), 响应头 {}ms",
                t0.elapsed().as_millis()
            ));
            // git 智能协议 POST：请求侧流式，不在掐断诊断范围。
            write_upstream(&log, resp, "stream", info, host, &path, false)
        }
        Ok(Err(e)) => {
            if let Some(h) = &pump {
                h.abort();
            }
            (log)(&format!("[流式] {host}{path} 上游响应失败: {e}"));
            plain_502()
        }
        Err(_) => {
            if let Some(h) = &pump {
                h.abort();
            }
            (log)(&format!(
                "[流式] {host}{path} 响应头预算({}s)超时",
                upstream::STREAM_HEAD_BUDGET_SECS
            ));
            plain_502()
        }
    }
}
pub(super) fn path_of(uri: &http::Uri) -> String {
    uri.path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default()
}
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn write_upstream(
    log: &LogFn,
    resp: hyper::Response<BoxBody>,
    route: &str,
    info: &UpstreamInfo,
    host: &str,
    path: &str,
    is_get: bool,
) -> axum::response::Response<BoxBody> {
    // 每请求一行日志（host+路径+状态+路由）；遥测是本地吞掉的 204 黑洞（不转发、
    // 无可失败环节），零信息量却每分钟刷几十条超长 URL，不上日志。
    if route != "telemetry" {
        (log)(&format!("[请求] {host}{path} -> {} ({route})", resp.status()));
    }
    let (mut parts, body) = resp.into_parts();
    parts.headers.remove("connection");
    parts.headers.remove("transfer-encoding");
    // no-store 开闸：浏览器缓存（HTTP 缓存 + bfcache）全面让位，一切以代理库存为准——
    // 资产/图片由库存层接（本机回环毫秒级），回退永远走真实导航（治回退跳页）。
    // githubassets 的 immutable / 首页的 must-revalidate 在此一律让位。
    parts
        .headers
        .insert(http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // 调用点恒传非空路由名，直写头。
    parts
        .headers
        .insert("x-gitport-route", HeaderValue::from_str(route).unwrap());
    let ip = info.lock().unwrap().clone();
    if !ip.is_empty() {
        parts
            .headers
            .insert("x-gitport-upstream", HeaderValue::from_str(&ip).unwrap());
    }
    let prefix = parts
        .extensions
        .remove::<PeekRaw>()
        .map(|p| p.0)
        .unwrap_or_default();
    let out_body = if prefix.is_empty() {
        body // BoxBody 错误已是 io::Error
    } else {
        upstream::prepend_body(prefix, body)
    };
    // 掐断监视：github.com 的 GET 交付途中被浏览器丢弃 = 软导航取数被取消的信号，
    // 回退跳页诊断的取证点；资产域跳转掐断是常态噪音不包。无体响应（204/304/HEAD）不包。
    let out_body = if is_get
        && host == "github.com"
        && !matches!(parts.status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        BoxBody::new(AbortWatch {
            inner: out_body,
            host: host.to_string(),
            path: path.to_string(),
            log: log.clone(),
            done: false,
        })
    } else {
        out_body
    };
    axum::response::Response::from_parts(parts, out_body)
}

/// 响应体掐断监视：poll 出流末标 done；Drop 时未 done = 没交付完就被丢 = 浏览器中途放弃。
/// 上游错误帧透传时标 done（错在上游不怪浏览器，不当掐断记）。
struct AbortWatch {
    inner: BoxBody,
    host: String,
    path: String,
    log: LogFn,
    done: bool,
}

impl http_body::Body for AbortWatch {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                self.done = true;
                Poll::Ready(Some(Err(e)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for AbortWatch {
    fn drop(&mut self) {
        if !self.done && quiet::first_time("abort", &self.path) {
            (self.log)(&format!(
                "[放弃] {}{} 浏览器中途掐断, 响应未交付完",
                self.host, self.path
            ));
        }
    }
}
fn mitm_unavailable(
    req: &hyper::Request<Incoming>,
    host: &str,
    reason: &str,
) -> axum::response::Response<BoxBody> {
    if req.method() != Method::GET {
        return plain_502();
    }
    let ui_port = config::webui_port();
    let host = html_escape(host);
    let html = format!(
        "<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\">\
<meta http-equiv=\"refresh\" content=\"8\"><title>{host} 暂时不可用</title>\
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;\
background:#0b0e14;color:#e8ecf3;font-family:\"Segoe UI\",\"Microsoft YaHei\",sans-serif}}\
.c{{max-width:420px;padding:40px;text-align:center;line-height:1.8}}\
.dot{{width:10px;height:10px;border-radius:50%;background:#d29922;display:inline-block;\
margin-right:10px;animation:p 1.2s ease-out infinite}}\
@keyframes p{{0%{{box-shadow:0 0 0 0 rgba(210,153,34,.4)}}70%{{box-shadow:0 0 0 8px rgba(210,153,34,0)}}100%{{box-shadow:0 0 0 0 rgba(210,153,34,0)}}}}\
h1{{font-size:19px;margin:0 0 14px}}p{{font-size:13.5px;color:#98a2b3;margin:6px 0}}\
code{{font-family:Consolas,monospace;color:#3fb950}}a{{color:#3fb950;text-decoration:none}}</style></head>\
<body><div class=\"c\"><h1><span class=\"dot\"></span>{host} 暂时不可用</h1>\
<p>{reason}</p>\
<p>本页每 8 秒自动刷新, 窗口一过即可打开。</p>\
<p>状态可查看工作台 <a href=\"http://127.0.0.1:{ui_port}\">127.0.0.1:{ui_port}</a>。</p>\
</div></body></html>",
    );
    axum::response::Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .header("content-type", "text/html; charset=utf-8")
        .header("retry-after", "8")
        .body(upstream::full_body(Bytes::from(html)))
        .unwrap()
}
#[cfg(test)]
#[path = "../../tests/server/mitm/mod.rs"]
mod tests;
