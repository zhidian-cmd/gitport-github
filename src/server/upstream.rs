//! 上游工具房：h2 开流原语 + 镜像连接器 + 头规则 + 服务层共用体类型与预算。
//! 通道账本在 pool/ledger.rs，搭建在 robot/，统一取用走 pool::get_or_build。
use crate::pool::ledger::{conn_pool, now_secs, H2Upstream};
use crate::robot::hands::Dialed;
use crate::util::{lock, LogFn};
use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use bytes::Bytes;
use http::{Request, Uri};
use http_body_util::BodyExt;
use hyper::Response;
use hyper_util::rt::TokioIo;
use std::time::{Duration, Instant};

/// 响应头预算超时错误码。
pub const ERR_BUDGET_TIMEOUT: &str = "响应预算超时";

/// h1 连接句柄（复用型）：同一连接顺序发多个请求（HTTP/1.1 keep-alive）。
pub(crate) type H1Sender = hyper::client::conn::http1::SendRequest<BoxBody>;

/// h1 握手：拨好的连接升级为可发送句柄，连接任务自管（随响应体读完自灭）。
pub(crate) async fn h1_connect(dialed: Dialed) -> Result<H1Sender, String> {
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(dialed))
        .await
        .map_err(|e| format!("h1 握手失败: {e}"))?;
    tokio::spawn(conn);
    Ok(sender)
}

/// 在既有 h1 连接上发一个请求（keep-alive 复用；响应头预算由调用方包）。
pub(crate) async fn h1_send_on(
    sender: &mut H1Sender,
    req: Request<BoxBody>,
    budget: Duration,
) -> Result<Response<BoxBody>, String> {
    let req = h1_origin_form(req)?;
    match tokio::time::timeout(budget, async {
        sender.ready().await.map_err(|e| format!("h1 就绪: {e}"))?;
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("h1 发送: {e}"))
    })
    .await
    {
        Ok(r) => r.map(|resp| resp.map(|b| BoxBody::new(b.map_err(std::io::Error::other)))),
        Err(_) => Err(ERR_BUDGET_TIMEOUT.to_string()),
    }
}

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

/// hop-by-hop 头（RFC 7230 §6.1）；镜像与 h2 请求头构造单点共用。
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
        if let Some(c) = g.get_mut(&up.id) {
            c.last_used = now_secs();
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
        let _ = send.send_data(Bytes::new(), true);
        (log)(&format!("[上游] 请求体转发完成: {sent}B"));
    })
}
/* ---------- h1 发送原语（镜像试探专用） ---------- */

/// hyper h1 不自动补 Host，绝对-form 会被服务端路由到默认后端；发送前改 origin-form + 显式补 Host。
pub(crate) fn h1_origin_form(mut req: hyper::Request<BoxBody>) -> Result<hyper::Request<BoxBody>, String> {
    let host = req
        .uri()
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| format!("h1 请求缺 authority: {}", req.uri()))?
        .to_string();
    let origin = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    *req.uri_mut() = origin
        .parse()
        .map_err(|e| format!("origin-form 改写失败({origin}): {e}"))?;
    let value = hyper::header::HeaderValue::from_str(&host)
        .map_err(|e| format!("host 头构造失败({host}): {e}"))?;
    req.headers_mut().insert("host", value);
    Ok(req)
}

/// h1 发送栈：一条连接一个请求，连接随响应体用完即弃，连接任务读完体自灭。
pub(crate) async fn h1_send(
    dialed: Dialed,
    req: hyper::Request<BoxBody>,
) -> Result<hyper::Response<BoxBody>, String> {
    let req = h1_origin_form(req)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(dialed))
        .await
        .map_err(|e| format!("h1 握手失败: {e}"))?;
    tokio::spawn(conn);
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("h1 发送: {e}"))?;
    Ok(resp.map(|b| BoxBody::new(b.map_err(std::io::Error::other))))
}

/// Range GET 统一构造（下载器/分片共用）：GET + 浏览器 UA + Range + extra 头；用绝对 URL（h2 从 URI 取 :authority）。
pub fn get_range(
    url: &str,
    first: u64,
    last: u64,
    extra: impl IntoIterator<Item = (&'static str, hyper::header::HeaderValue)>,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut b = hyper::Request::builder()
        .method(http::Method::GET)
        .uri(url)
        .header(http::header::USER_AGENT, BROWSER_UA)
        .header(http::header::RANGE, format!("bytes={first}-{last}"));
    for (name, value) in extra {
        b = b.header(name, value);
    }
    b.body(empty_body()).map_err(|e| format!("请求构造失败({e})"))
}

pub const MAX_REPLAY_BODY: usize = 1024 * 1024;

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
            return true;
        }
        let Some(params) = rest.strip_prefix(';') else {
            continue; // 前缀误中（"gzipx" 之于 "gzip"），跳过
        };
        for kv in params.split(';') {
            if let Some(q) = kv.strip_prefix("q=") {
                let zero = q == "0"
                    || q.strip_prefix("0.")
                        .is_some_and(|rest| rest.chars().all(|c| c == '0'));
                return !zero;
            }
        }
        return true;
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

/// 客户端是否接受 zstd（Zstandard，解压最快）。
pub fn accepts_zstd<B>(req: &hyper::Request<B>) -> bool {
    accepts_token(req, "zstd")
}

/// 客户端是否接受 deflate（HTTP 传统 zlib 包裹档）。
pub fn accepts_deflate<B>(req: &hyper::Request<B>) -> bool {
    accepts_token(req, "deflate")
}

/// 重写上游请求：绝对 URL 化 + 剥代理头；按域名压缩标记强制协商。
/// 标记来自总机查表：查到 br/zstd/gzip/deflate/none 就按标记申请（与客户端解压能力取交集）；
/// 查不到（Any）则全发 br,zstd,gzip,deflate 让服务器自选，下游拿到响应后观察记表。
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
    // accept-encoding 一律由压缩标记决定，客户端原头剥掉；代理头恒剥。
    for (k, v) in req.headers() {
        let low = k.as_str().to_lowercase();
        if low == "accept-encoding" || low == "proxy-connection" || low == "proxy-authorization" {
            continue;
        }
        out = out.header(k, v);
    }
    let mark = crate::settings::encoding_of(host);
    if let Some(enc) = mark.accept_value(
        accepts_brotli(req),
        accepts_zstd(req),
        accepts_gzip(req),
        accepts_deflate(req),
    ) {
        out = out.header("accept-encoding", enc);
    }
    out.body(empty_body()).map_err(|e| e.to_string())
}

/// 从一次请求/响应推断域名压缩能力：只有发过 br（全档清单必有 br）申请时才有结论
/// （只发部分档时，上游回的编码不能证明它不吃其他档）。发过 br 却没回压缩头 / 回
/// identity = 上游不提供压缩（裸奔）；回的编码必须在我们发出去的清单里，清单外
/// （上游违反协商）不下结论、不记表。
pub fn infer_encoding(
    sent_accept: Option<&str>,
    got_encoding: Option<&str>,
) -> Option<crate::settings::Encoding> {
    let sent = sent_accept?;
    if !sent
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("br"))
    {
        return None;
    }
    let Some(got) = got_encoding else {
        return Some(crate::settings::Encoding::None);
    };
    let got = got.trim();
    if got.eq_ignore_ascii_case("identity") {
        return Some(crate::settings::Encoding::None);
    }
    // 回的编码必须在我们发过的清单里（上游违反协商不下结论）。
    if !sent
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case(got))
    {
        return None;
    }
    if got.eq_ignore_ascii_case("br") {
        Some(crate::settings::Encoding::Br)
    } else if got.eq_ignore_ascii_case("zstd") {
        Some(crate::settings::Encoding::Zstd)
    } else if got.eq_ignore_ascii_case("gzip") {
        Some(crate::settings::Encoding::Gzip)
    } else if got.eq_ignore_ascii_case("deflate") {
        Some(crate::settings::Encoding::Deflate)
    } else {
        None
    }
}

/// 观察上游实际用的压缩编码并记表：有结论才写。返回是否新记了一条。
pub fn observe_encoding(
    host: &str,
    sent_accept: Option<&str>,
    got_encoding: Option<&str>,
) -> bool {
    let Some(mark) = infer_encoding(sent_accept, got_encoding) else {
        return false;
    };
    crate::settings::note_encoding(host, mark)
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

/* ---------- 服务层共用体类型：体别名与构造器、请求预算 ---------- */

pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;
pub type Incoming = hyper::body::Incoming;

/// BoxBody 构造收口：Empty/Full + io 错误映射统一走此。
pub fn empty_body() -> BoxBody {
    BoxBody::new(http_body_util::Empty::<Bytes>::new().map_err(std::io::Error::other))
}

pub fn full_body(b: Bytes) -> BoxBody {
    BoxBody::new(http_body_util::Full::new(b).map_err(std::io::Error::other))
}

/// 其他域响应头预算 2s。
pub const REQUEST_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(test)]
#[path = "../tests/server/upstream.rs"]
mod tests;
 
