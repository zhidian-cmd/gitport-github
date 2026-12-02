//! 上游工具房：h2/h1.1 开流原语 + 镜像连接器 + 头规则。
//! 通道账本在 pool/ledger.rs，搭建在 robot/，统一取用走 pool::get_or_build。
use super::protocol::{empty_body, BoxBody};
use crate::pool::ledger::{conn_pool, now_secs, H2Upstream};
use crate::robot::hands::{self as hands, Dialed};
use crate::util::{lock, LogFn};
use std::sync::atomic::AtomicU32;
use bytes::Bytes;
use http::{Request, Uri};
use http_body_util::BodyExt;
use hyper::Response;
use hyper_util::client::legacy::Client as LegacyClient;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tower_service::Service;

/// 响应头预算超时错误码。
pub const ERR_BUDGET_TIMEOUT: &str = "响应预算超时";

/// 门房开流：字节由 hyper 直接搬运，本层不加跳；顺带刷新连接空闲期。
pub async fn stream_on(
    up: &H2Upstream,
    out: &Request<BoxBody>,
    body: &Option<Bytes>,
    budget: Duration,
) -> Result<(Response<BoxBody>, u64), String> {
    let t0 = Instant::now();
    match tokio::time::timeout(budget, h2_send(up, out, body)).await {
        Ok(r) => r.map(|resp| (resp, t0.elapsed().as_millis() as u64)),
        Err(_) => Err(ERR_BUDGET_TIMEOUT.to_string()),
    }
}


pub const STREAM_HEAD_BUDGET_SECS: u64 = 1800;

/// 镜像/后台拉取恒定浏览器 UA（CF 系镜像拦非浏览器 UA），全仓唯一一份。
pub const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// hop-by-hop 头（RFC 7230 §6.1）；mirror_request 与 h2_request_head 单点共用。
pub fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te"
    )
}

/// 纯 CDN 域（githubassets.com / github.io）剥 Cookie/Authorization，其余不剥。
pub fn strip_credentials(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "githubassets.com"
        || h.ends_with(".githubassets.com")
        || h == "github.io"
        || h.ends_with(".github.io")
}

fn h2_request_head(out: &hyper::Request<BoxBody>) -> Result<hyper::Request<()>, String> {
    // 按 :authority（真实目标域名）判是否剥凭据。
    let strip = out
        .uri()
        .authority()
        .map(|a| strip_credentials(a.host()))
        .unwrap_or(false);
    let mut builder = hyper::Request::builder()
        .method(out.method())
        .uri(out.uri());
    for (k, v) in out.headers() {
        let low = k.as_str().to_lowercase();
        if is_hop_by_hop(&low) {
            continue;
        }
        if strip && matches!(low.as_str(), "cookie" | "authorization") {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder.body(()).map_err(|e| e.to_string())
}
/// 在途计数凭据：建流 +1，body 结束/丢弃 -1（随 body 生命周期）。
pub struct StreamGuard {
    inflight: Arc<AtomicU32>,
}

impl StreamGuard {
    fn new(inflight: Arc<AtomicU32>) -> Self {
        inflight.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self { inflight }
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.inflight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// h2 响应头 future → Response；体逐块即时 release_capacity。
pub async fn h2_recv_response(
    resp_fut: h2::client::ResponseFuture,
    guard: StreamGuard,
) -> Result<hyper::Response<BoxBody>, String> {
    let resp = resp_fut.await.map_err(|e| format!("h2 响应: {e}"))?;
    let (parts, mut recv) = resp.into_parts();
    let body_stream = futures_util::stream::poll_fn(move |cx| {
        // guard 随 body 存活，body 结束/丢弃时归还槽位。
        let _keep = &guard;
        match recv.poll_data(cx) {
        std::task::Poll::Ready(Some(Ok(chunk))) => {
            let _ = recv.flow_control().release_capacity(chunk.len());
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
        }
        std::task::Poll::Ready(Some(Err(e))) => {
            std::task::Poll::Ready(Some(Err(std::io::Error::other(e))))
        }
        std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
        std::task::Poll::Pending => std::task::Poll::Pending,
        }
    });
    Ok(hyper::Response::from_parts(
        parts,
        BoxBody::new(http_body_util::StreamBody::new(body_stream)),
    ))
}
/// 流前置三步：等配额 → 剥逐跳头 → 发头帧；eos 表示头帧即请求终点。
pub async fn h2_open_stream(
    up: &H2Upstream,
    out: &hyper::Request<BoxBody>,
    eos: bool,
) -> Result<
    (
        h2::client::ResponseFuture,
        h2::SendStream<Bytes>,
        StreamGuard,
    ),
    String,
> {
    // 每次开流刷新连接空闲期。
    {
        let mut g = lock(conn_pool());
        if let Some(h) = g.get_mut(&up.ip) {
            if let Some(c) = h.iter_mut().find(|c| c.up.id == up.id) {
                c.last_used = now_secs();
            }
        }
    }
    let mut send = up.send.clone();
    send = send.ready().await.map_err(|e| format!("h2 流配额: {e}"))?;
    let (fut, stream) = send
        .send_request(h2_request_head(out)?, eos)
        .map_err(|e| format!("h2 发送: {e}"))?;
    // 流真正建出才计入在途；ready() 前的配额等待不占槽位。
    Ok((fut, stream, StreamGuard::new(up.inflight.clone())))
}

pub async fn h2_send(
    up: &H2Upstream,
    out: &hyper::Request<BoxBody>,
    body: &Option<Bytes>,
) -> Result<hyper::Response<BoxBody>, String> {
    let has_body = body.as_ref().is_some_and(|b| !b.is_empty());
    let (resp_fut, mut send_stream, guard) = h2_open_stream(up, out, !has_body).await?;
    if has_body {
        send_stream
            .send_data(body.as_ref().unwrap().clone(), true)
            .map_err(|e| format!("h2 请求体: {e}"))?;
    }
    h2_recv_response(resp_fut, guard).await
}
/// 请求体泵：按对端窗口分片发送，客户端断开弃流不补 EOS。
pub fn h2_spawn_pump(
    mut send: h2::SendStream<Bytes>,
    mut body: BoxBody,
    log: LogFn,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sent: u64 = 0;
        loop {
            let frame = match body.frame().await {
                Some(Ok(f)) => f,
                Some(Err(e)) => {
                    (log)(&format!(
                        "[上游] 请求体转发中止(已发 {sent}B): 客户端读取失败 {e}"
                    ));
                    return;
                }
                None => break,
            };
            let mut chunk = match frame.into_data() {
                Ok(d) => d,
                Err(_) => break, // 尾帧（trailer 类）：按体结束处理
            };
            while !chunk.is_empty() {
                send.reserve_capacity(chunk.len());
                match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                    Some(Ok(n)) if n > 0 => {
                        let piece = chunk.split_to(n.min(chunk.len()));
                        sent += piece.len() as u64;
                        if let Err(e) = send.send_data(piece, false) {
                            (log)(&format!("[上游] 请求体转发中止(已发 {sent}B): {e}"));
                            return;
                        }
                    }
                    Some(Ok(_)) => {} // 授予 0：继续等下次窗口唤醒
                    Some(Err(e)) => {
                        (log)(&format!(
                            "[上游] 请求体转发流控窗口错误(已发 {sent}B): {e}"
                        ));
                        return;
                    }
                    None => {
                        (log)(&format!("[上游] 请求体转发: 上游重置流(已发 {sent}B)"));
                        return;
                    }
                }
            }
        }
        let _ = send.send_data(Bytes::new(), true); // 干净收尾: EOS
        (log)(&format!("[上游] 请求体转发完成: {sent}B"));
    })
}
#[derive(Clone)]
pub struct MirrorConnector {
    log: LogFn,
}
impl Service<Uri> for MirrorConnector {
    type Response = TokioIo<Dialed>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<TokioIo<Dialed>, std::io::Error>> + Send>>;
    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, uri: Uri) -> Self::Future {
        let host = uri.host().unwrap_or("").to_lowercase();
        let log = self.log.clone();
        Box::pin(async move {
            let t0 = std::time::Instant::now();
            let tls = hands::dial_tls_simple(&host).await?;
            let alpn = tls.ssl().selected_alpn_protocol().unwrap_or_default();
            (log)(&format!(
                "[镜像拨号] {host} TLS {}ms alpn={}",
                t0.elapsed().as_millis(),
                String::from_utf8_lossy(alpn)
            ));
            Ok(TokioIo::new(Dialed::Tls(tls)))
        })
    }
}
const MIRROR_POOL_MAX_IDLE: usize = 4;
const MIRROR_POOL_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

static MIRROR_CLIENT: std::sync::OnceLock<LegacyClient<MirrorConnector, BoxBody>> =
    std::sync::OnceLock::new();

/// 镜像腿共享客户端（进程内单例）：ALPN 出 h2 时 legacy 自动切 h2 驱动，连接多路复用。
pub fn mirror_client(log: &LogFn) -> &'static LegacyClient<MirrorConnector, BoxBody> {
    MIRROR_CLIENT.get_or_init(|| {
        let mut b = LegacyClient::builder(TokioExecutor::new());
        b.pool_max_idle_per_host(MIRROR_POOL_MAX_IDLE)
            .pool_idle_timeout(MIRROR_POOL_IDLE)
            // pool_idle_timeout 须配 pool_timer 才生效。
            .pool_timer(hyper_util::rt::TokioTimer::new())
            .retry_canceled_requests(true)
            // h2 窗口顶到 2^31−1（默认 64KB 太窄）：新流一次灌满，窗口不预分配内存、背压靠 release_capacity。
            .http2_initial_stream_window_size(i32::MAX as u32)
            .http2_initial_connection_window_size(i32::MAX as u32);
        b.build(MirrorConnector { log: log.clone() })
    })
}
pub const MAX_REPLAY_BODY: usize = 1024 * 1024;

// ---- h1.1 通道：一条 TCP 连接 = 一个 http/1.1 驱动 = 一次一个请求 ----
// 建连与消费都归 download 门（h1.1 优选机器人），本文件只出句柄与开流原语。

/// h1.1 通道句柄：一次只跑一个请求，多条通道各跑各的——独立 TCP 拥塞窗口
/// 互不连累。Drop 即通知驱动断 IO。
pub struct H1Upstream {
    /// 主动关闭信号：不要了 notify 一下，驱动退出即断 IO。
    pub close: Arc<tokio::sync::Notify>,
    pub(crate) send: hyper::client::conn::http1::SendRequest<BoxBody>,
}

impl Drop for H1Upstream {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

/// h1.1 开流：ready 后发请求（一次一个，正好"通道"语义），预算罩响应头。
pub(crate) async fn stream_on_h1(
    up: &mut H1Upstream,
    req: Request<BoxBody>,
    budget: Duration,
) -> Result<Response<BoxBody>, String> {
    let fut = async {
        up.send
            .ready()
            .await
            .map_err(|e| format!("h1.1 连接不可用: {e}"))?;
        up.send
            .send_request(req)
            .await
            .map_err(|e| format!("h1.1 请求失败: {e}"))
    };
    match tokio::time::timeout(budget, fut).await {
        Ok(r) => r.map(|resp| {
            // http1 体是 Incoming：包成统一 BoxBody（io::Error 口径）。
            resp.map(|b| BoxBody::new(BodyExt::map_err(b, std::io::Error::other)))
        }),
        Err(_) => Err(ERR_BUDGET_TIMEOUT.to_string()),
    }
}

/// http/1.1 握手：连接交给驱动任务——关闭信号或服务端断开即退出断 IO
/// （客户端 http1 无优雅收尾，Drop 即关连接）。
pub async fn h1_from_dialed(
    host: &str,
    conn_io: Dialed,
) -> Result<H1Upstream, String> {
    let (send, mut conn) = tokio::time::timeout(
        Duration::from_secs(crate::config::H1_HANDSHAKE_TIMEOUT_SECS),
        hyper::client::conn::http1::handshake(TokioIo::new(conn_io)),
    )
    .await
    .map_err(|_| {
        format!(
            "h1.1 握手超时({}s): {host}",
            crate::config::H1_HANDSHAKE_TIMEOUT_SECS
        )
    })?
    .map_err(|e| format!("h1.1 握手失败: {e}"))?;
    let close = Arc::new(tokio::sync::Notify::new());
    let close2 = close.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = close2.notified() => {}
            _ = &mut conn => {}
        }
        drop(conn); // 通知关闭或服务端断开：Drop 即断 IO
    });
    Ok(H1Upstream { close, send })
}
/// 客户端是否接受指定压缩编码：裸 token = 默认接受；q=0/0.0/0.000 = 明确拒绝。
fn accepts_token<B>(req: &hyper::Request<B>, token: &str) -> bool {
    let Some(v) = req
        .headers()
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    for item in v.split(',') {
        // 去空白 + 小写（"gzip ; q=0" 合法）。
        let item: String = item
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        let Some(rest) = item.strip_prefix(token) else {
            continue;
        };
        if rest.is_empty() {
            return true; // 裸 token = 默认接受
        }
        let Some(params) = rest.strip_prefix(';') else {
            continue; // 前缀误中（"gzipx" 之于 "gzip"），跳过
        };
        for kv in params.split(';') {
            if let Some(q) = kv.strip_prefix("q=") {
                // q=0 / 0.0 / 0.000 = 明确拒绝
                let zero = q == "0"
                    || q.strip_prefix("0.")
                        .is_some_and(|rest| rest.chars().all(|c| c == '0'));
                return !zero;
            }
        }
        return true; // 有 token 无 q 参数 = 接受
    }
    false
}

/// 客户端是否接受 gzip：缓存分桶与强制压缩的判定之一。
pub fn accepts_gzip<B>(req: &hyper::Request<B>) -> bool {
    accepts_token(req, "gzip")
}

/// 客户端是否接受 br（Brotli，比 gzip 小约 16%）。
pub fn accepts_brotli<B>(req: &hyper::Request<B>) -> bool {
    accepts_token(req, "br")
}

/// 编码档：br 优先、gzip 兜底、否则 identity；强制编码与缓存解析同源。
pub fn encoding_bucket<B>(req: &hyper::Request<B>) -> &'static str {
    if accepts_brotli(req) {
        "br"
    } else if accepts_gzip(req) {
        "gzip"
    } else {
        "identity"
    }
}

/// 重写上游请求：绝对 URL 化 + 剥代理头；嗅探型 host 强制压缩协商。
pub fn upstream_request<B>(
    req: &hyper::Request<B>,
    host: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let uri: Uri = format!("https://{host}{path}")
        .parse()
        .map_err(|_| format!("非法上游 URI: {host}{path}"))?;
    let mut out = hyper::Request::builder().method(method).uri(uri);
    // 嗅探型 host（github.com/api.github.com）强制压缩协商。
    let sniffed = host == "github.com" || host == "api.github.com";
    for (k, v) in req.headers() {
        let low = k.as_str().to_lowercase();
        if (sniffed && low == "accept-encoding")
            || low == "proxy-connection"
            || low == "proxy-authorization"
        {
            continue;
        }
        out = out.header(k, v);
    }
    // 仅客户端声明接受时强制双档 br,gzip（curl/git 无解压能力）。
    if sniffed {
        let forced = if accepts_brotli(req) && accepts_gzip(req) {
            Some("br, gzip")
        } else if accepts_brotli(req) {
            Some("br")
        } else if accepts_gzip(req) {
            Some("gzip")
        } else {
            None
        };
        if let Some(enc) = forced {
            out = out.header("accept-encoding", enc);
        }
    }
    out.body(empty_body()).map_err(|e| e.to_string())
}
pub fn prepend_body(prefix: Vec<bytes::Bytes>, tail: BoxBody) -> BoxBody {
    use futures_util::StreamExt;
    let tail_stream = http_body_util::BodyExt::into_data_stream(tail);
    let stream = futures_util::stream::iter(
        prefix
            .into_iter()
            .map(|b| Ok::<_, std::io::Error>(hyper::body::Frame::data(b))),
    )
    .chain(tail_stream.map(|r| r.map(hyper::body::Frame::data)));
    BoxBody::new(http_body_util::StreamBody::new(stream))
}

#[cfg(test)]
#[path = "../tests/server/upstream.rs"]
mod tests;
 
