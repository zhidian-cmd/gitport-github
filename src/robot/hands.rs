//! 握手执行器：按 IP 拨号无 SNI、证书不校验（握上即通）；域名拨镜像由调用方自带 SNI=host。BoringSSL 造 Chrome 指纹。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use boring::ssl::{NameType, Ssl, SslContextBuilder, SslMethod, SslSession, SslVerifyMode};
use foreign_types::{ForeignType, ForeignTypeRef};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub type BoringTls = tokio_boring::SslStream<TcpStream>;

pub enum Dialed {
    Plain(TcpStream),
    Tls(BoringTls),
}

impl AsyncRead for Dialed {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Dialed::Plain(t) => std::pin::Pin::new(t).poll_read(cx, buf),
            Dialed::Tls(t) => std::pin::Pin::new(t).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Dialed {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Dialed::Plain(t) => std::pin::Pin::new(t).poll_write(cx, buf),
            Dialed::Tls(t) => std::pin::Pin::new(t).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Dialed::Plain(t) => std::pin::Pin::new(t).poll_flush(cx),
            Dialed::Tls(t) => std::pin::Pin::new(t).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Dialed::Plain(t) => std::pin::Pin::new(t).poll_shutdown(cx),
            Dialed::Tls(t) => std::pin::Pin::new(t).poll_shutdown(cx),
        }
    }
}

impl hyper_util::client::legacy::connect::Connection for Dialed {
    fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
        let mut c = hyper_util::client::legacy::connect::Connected::new();
        let alpn = match self {
            Dialed::Tls(t) => t.ssl().selected_alpn_protocol(),
            Dialed::Plain(_) => None,
        };
        if alpn == Some(b"h2") {
            c = c.negotiated_h2();
        }
        c
    }
}

fn io_err(msg: String) -> std::io::Error {
    std::io::Error::other(msg)
}

/// TLS 会话恢复缓存：按键存最近一张 ticket，重拨走 1-RTT；仅内存，不启用 0-RTT。
fn session_cache() -> &'static std::sync::Mutex<HashMap<String, SslSession>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<String, SslSession>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn apply_cached_session(ssl: &mut Ssl, mode: &str) {
    if mode.is_empty() {
        return; // 无 SNI 拨号不进缓存，恒完整握手
    }
    let ticket = session_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(mode)
        .cloned();
    if let Some(s) = ticket {
        // SAFETY: 握手前注入；SslSession 是 Send+Sync。
        unsafe {
            let _ = ssl.set_session(&s);
        }
    }
}

fn build_ssl_context() -> std::io::Result<boring::ssl::SslContext> {
    let mut ctx_b = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| io_err(format!("BoringSSL 上下文初始化失败: {e}")))?;
    // 证书不校验：TLS 只负责加密，握上即通；对面是谁不再验。
    ctx_b.set_verify(SslVerifyMode::NONE);
    ctx_b.set_grease_enabled(true); // Chrome GREASE（SSL_CTX_set_grease_enabled）
                                    // ALPN h2,http/1.1（缺 ALPN 会全灭）。
    ctx_b
        .set_alpn_protos(b"\x02h2\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    // CLIENT 模式只触发 new_session_cb；注入由 apply_cached_session 显式做。
    ctx_b.set_session_cache_mode(boring::ssl::SslSessionCacheMode::CLIENT);
    ctx_b.set_new_session_callback(|ssl, session| {
        if let Some(sni) = ssl.servername(NameType::HOST_NAME) {
            if !sni.is_empty() {
                session_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(sni.to_owned(), session);
            }
        }
    });
    Ok(ctx_b.build())
}

fn default_ssl_context() -> std::io::Result<&'static boring::ssl::SslContext> {
    static CTX: std::sync::OnceLock<boring::ssl::SslContext> = std::sync::OnceLock::new();
    if let Some(ctx) = CTX.get() {
        return Ok(ctx);
    }
    let built = build_ssl_context()?;
    let _ = CTX.set(built);
    Ok(CTX.get().expect("上下文刚已写入"))
}

/// 证书不校验，只出握手上下文。
pub(crate) fn client_ssl() -> std::io::Result<Ssl> {
    Ssl::new(default_ssl_context()?).map_err(|e| io_err(format!("Ssl 初始化失败: {e}")))
}

/// 限时 TLS 握手共用尾：label 进错误文案以区分镜像腿/池腿。
pub(crate) async fn tls_handshake(
    ssl: Ssl,
    tcp: TcpStream,
    label: &str,
    tls_ms: u64,
) -> std::io::Result<BoringTls> {
    tokio::time::timeout(
        Duration::from_millis(tls_ms),
        tokio_boring::SslStreamBuilder::new(ssl, tcp).connect(),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{label}TLS 握手超时")))?
    .map_err(|e| io_err(format!("{label}TLS 握手失败: {e}")))
}

async fn tls_connect(tcp: TcpStream) -> std::io::Result<BoringTls> {
    let ssl = client_ssl()?;
    let tls = tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS).await?;
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if proto != b"h2" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("上游未协商出 h2(得到 {:?})", String::from_utf8_lossy(proto)),
        ));
    }
    Ok(tls)
}

static DIAL_GATE: tokio::sync::OnceCell<Arc<tokio::sync::Semaphore>> =
    tokio::sync::OnceCell::const_new();

pub(crate) async fn gate_acquire() -> tokio::sync::SemaphorePermit<'static> {
    let gate = DIAL_GATE
        .get_or_init(|| async {
            Arc::new(tokio::sync::Semaphore::new(crate::config::DIAL_GATE_SIZE))
        })
        .await;
    gate.acquire().await.expect("信号量未关闭")
}

/// 地址保险：环回/私网/链路本地/CGNAT/组播/保留段一律拒；内嵌 v4 的 v6 折回 v4 再判。
pub(crate) fn bogon_addr(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    fn v4_from(hi: u16, lo: u16) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(
            (hi >> 8) as u8,
            hi as u8,
            (lo >> 8) as u8,
            lo as u8,
        ))
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || o[0] == 0 // 0.0.0.0/8
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] & 0xf0) == 224 // 224.0.0.0/4 组播
                || (o[0] & 0xf0) == 240 // 240.0.0.0/4 保留
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 6to4 任播
                || (o[0] == 198 && matches!(o[1], 18 | 19)) // 198.18.0.0/15
        }
        IpAddr::V6(v6) => {
            if let Some(m) = v6.to_ipv4_mapped() {
                return bogon_addr(IpAddr::V4(m));
            }
            let s = v6.segments();
            if v6.is_loopback()
                || v6.is_unspecified()
                || s[0] & 0xffc0 == 0xfe80 // fe80::/10 链路本地
                || s[0] & 0xfe00 == 0xfc00 // fc00::/7 ULA
                || s[0] & 0xff00 == 0xff00 // ff00::/8 组播
            {
                return true;
            }
            // IPv4-compatible ::a.b.c.d
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 {
                return bogon_addr(v4_from(s[6], s[7]));
            }
            // 6to4 2002:<v4>::/48
            if s[0] == 0x2002 {
                return bogon_addr(v4_from(s[1], s[2]));
            }
            // Teredo 2001:0000::/32：服务端 v4 在 s[2],s[3]，客户端 v4 取反。
            if s[0] == 0x2001 && s[1] == 0 {
                return bogon_addr(v4_from(s[2], s[3])) || bogon_addr(v4_from(!s[6], !s[7]));
            }
            false
        }
    }
}

/// 统一系统 DNS 解析入口：域名 → 过滤内网/保留地址后的 IP 列表；5s 超时。
/// 所有按域名拨（查系统 DNS 来源）的地方共用这一道工序。
pub(crate) async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
    let addr = format!("{host}:{port}");
    let lookup =
        tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(&addr)).await;
    match lookup {
        Err(_) => Err(io_err(format!("系统 DNS 解析超时: {host}"))),
        Ok(Err(e)) => Err(io_err(format!("系统 DNS 解析失败: {host}: {e}"))),
        Ok(Ok(it)) => {
            let addrs: Vec<std::net::SocketAddr> = it.filter(|a| !bogon_addr(a.ip())).collect();
            if addrs.is_empty() {
                Err(io_err(format!("{host} 解析到内网/保留地址, 拒拨")))
            } else {
                Ok(addrs)
            }
        }
    }
}

// ---- DoH（DNS over HTTPS，JSON API）----
// 表外域名解析不再单吊系统 DNS：并发问系统 DNS + 三家 DoH，去重合并。
// JSON API（application/dns-json）免二进制协议，serde_json 直接解析，零新依赖。

/// (直连 IP, SNI/Host, 查询路径)——直连 IP 免 DNS；SNI 用各家真域名。
const DOH_PROVIDERS: &[(&str, &str, &str)] = &[
    ("223.5.5.5", "dns.alidns.com", "/resolve"),
    ("119.29.29.29", "dot.dnspod.cn", "/dns-query"),
    ("1.1.1.1", "cloudflare-dns.com", "/resolve"),
];

/// DoH 查询/收体预算。
const DOH_BUDGET: Duration = Duration::from_millis(2500);

/// DoH JSON 单源查询：GET {path}?name={name}&type={rr} → 应答正文。
/// resolve_quad（type 1 取 A 记录）与 keys（type 65 取 ECH 公钥）共用同一传输。
pub(crate) async fn doh_json_query(
    ip: &str,
    sni: &str,
    path: &str,
    name: &str,
    rr: u16,
) -> Result<String, String> {
    use crate::pool::ledger::{H2Upstream, NEXT_ID};
    use crate::server::protocol::empty_body;
    use crate::server::upstream::h2_send;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicU32, Ordering};
    let mut ssl = client_ssl().map_err(|e| format!("DoH {ip} TLS 上下文失败: {e}"))?;
    ssl.set_hostname(sni)
        .map_err(|e| format!("DoH {ip} SNI 失败: {e}"))?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(crate::config::TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect((ip, 443)),
    )
    .await
    .map_err(|_| format!("DoH {ip} 连接超时"))?
    .map_err(|e| format!("DoH {ip} 连接失败: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let tls = tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS)
        .await
        .map_err(|e| format!("DoH {ip} TLS 握手: {e}"))?;
    // ALPN 已声明 h2 且服务端选 h2：按 h2 拆信，跟全仓上游栈一致，不再硬按 h1 解析。
    let (send, conn) = tokio::time::timeout(DOH_BUDGET, h2::client::Builder::new().handshake(tls))
        .await
        .map_err(|_| format!("DoH {ip} h2 握手超时"))?
        .map_err(|e| format!("DoH {ip} h2 握手失败: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let up = H2Upstream {
        ip: ip.to_string(),
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        owner: None,
        max_streams: 100,
        inflight: Arc::new(AtomicU32::new(0)),
        overflow: false,
        close: Arc::new(tokio::sync::Notify::new()),
        send,
    };
    // h2 从绝对 URI 取 :authority/:path，不用再手塞 host 头。
    let req = hyper::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://{sni}{path}?name={name}&type={rr}"))
        .header("accept", "application/dns-json")
        .body(empty_body())
        .map_err(|e| format!("DoH {ip} 请求构造失败: {e}"))?;
    let resp = tokio::time::timeout(DOH_BUDGET, h2_send(&up, &req, &None))
        .await
        .map_err(|_| format!("DoH {ip} 应答超时"))?
        .map_err(|e| format!("DoH {ip} 请求失败: {e}"))?;
    let body = tokio::time::timeout(DOH_BUDGET, resp.into_body().collect())
        .await
        .map_err(|_| format!("DoH {ip} 收体超时"))?
        .map_err(|e| format!("DoH {ip} 收体失败: {e}"))?
        .to_bytes();
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// DoH JSON 单源查询：A 记录（type 1）→ IPv4 列表。
async fn doh_json(
    ip: &str,
    sni: &str,
    path: &str,
    name: &str,
) -> Result<Vec<std::net::IpAddr>, String> {
    let body = doh_json_query(ip, sni, path, name, 1).await?;
    parse_doh_json(body.as_bytes())
}

/// 解析 DoH JSON 应答：Answer[] 里取 type==1（A 记录）。
fn parse_doh_json(body: &[u8]) -> Result<Vec<std::net::IpAddr>, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("DoH 应答非 JSON: {e}"))?;
    let mut out = Vec::new();
    if let Some(list) = v.get("Answer").and_then(|a| a.as_array()) {
        for a in list {
            if a.get("type").and_then(|t| t.as_i64()) == Some(1) {
                if let Some(s) = a.get("data").and_then(|d| d.as_str()) {
                    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                        out.push(ip);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// 多源合并：bogon 过滤 + 按 IP 去重（顺序=来源先后）。
fn merge_addrs(sources: Vec<Vec<std::net::IpAddr>>) -> Vec<std::net::IpAddr> {
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for src in sources {
        for ip in src {
            if bogon_addr(ip) || out.contains(&ip) {
                continue;
            }
            out.push(ip);
        }
    }
    out
}

/// 四路并发解析（系统 DNS + 三家 DoH）：去重合并为 SocketAddr 列表。
pub(crate) async fn resolve_quad(host: &str, port: u16) -> Vec<std::net::SocketAddr> {
    use futures_util::future::join_all;
    let mut futs: Vec<
        std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, String>> + Send>,
        >,
    > = vec![Box::pin(async move {
        resolve(host, port)
            .await
            .map_err(|e| format!("系统 DNS: {e}"))
            .map(|list| list.into_iter().map(|a| a.ip()).collect())
    })];
    for &(ip, sni, path) in DOH_PROVIDERS {
        futs.push(Box::pin(async move { doh_json(ip, sni, path, host).await }));
    }
    let results = join_all(futs).await;
    let merged = merge_addrs(results.into_iter().filter_map(|r| r.ok()).collect());
    merged
        .into_iter()
        .map(|ip| std::net::SocketAddr::new(ip, port as u16))
        .collect()
}

/// 拨号端口：生产恒 443；测试可覆盖。
#[cfg(not(test))]
fn dial_port() -> u16 {
    443
}

#[cfg(test)]
static TEST_DIAL_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

#[cfg(test)]
fn dial_port() -> u16 {
    match TEST_DIAL_PORT.load(std::sync::atomic::Ordering::SeqCst) {
        0 => 443,
        p => p,
    }
}

/// 测试专用：0 = 复位为 443。
#[cfg(test)]
pub fn set_dial_port(p: u16) {
    TEST_DIAL_PORT.store(p, std::sync::atomic::Ordering::SeqCst);
}

/// 拨一条内核：调用方持闸门名额；TCP → 可选 TLS（无 SNI，证书不校验）。
async fn dial_one_inner(ip: &str, tls_handshake: bool) -> std::io::Result<Dialed> {
    let addr = format!("{ip}:{}", dial_port());
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP 拨号超时"))??;
    let _ = tcp.set_nodelay(true);

    if !tls_handshake {
        return Ok(Dialed::Plain(tcp));
    }

    let tls = tls_connect(tcp).await?;
    Ok(Dialed::Tls(tls))
}

/// 拨一条：TCP → 可选 TLS。带全局闸门，供常规请求走。
pub async fn dial_one(ip: &str, tls_handshake: bool) -> std::io::Result<Dialed> {
    let _permit = gate_acquire().await;
    dial_one_inner(ip, tls_handshake).await
}

/// 拨一条带真 SNI 的 TLS（表外镜像域名专用：SNI=host，证书仍不校验）。
/// ALPN 吃上下文默认（h2 优先）；协商结果核对由调用方做。
pub async fn dial_one_sni(ip: &str, host: &str) -> std::io::Result<Dialed> {
    let _permit = gate_acquire().await;
    let addr = format!("{ip}:{}", dial_port());
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP 拨号超时"))??;
    let _ = tcp.set_nodelay(true);
    let mut ssl = client_ssl()?;
    ssl.set_hostname(host)
        .map_err(|e| std::io::Error::other(format!("SNI 设置失败: {e}")))?;
    Ok(Dialed::Tls(tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS).await?))
}

/// 协商结果核对：必须是 h2（空 = 服务器无视 ALPN，按 h1 论，杀）。
pub(crate) fn require_alpn_h2(tls: &BoringTls, ip: &str) -> Result<(), String> {
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if proto != b"h2" {
        return Err(format!(
            "{ip} 协商出非 h2 协议: {:?}（固定 h2，该源出局）",
            String::from_utf8_lossy(proto)
        ));
    }
    Ok(())
}

/// ECH 拨号原语：TCP → 双信封 TLS，真名锁进加密内层，外层 SNI = 公钥公共名（GFW 只见外层）；
/// 服务器拒收内层即作废钥匙重拉；不参与会话缓存。
pub async fn dial_one_ech(ip: &str, host: &str, ech_name: &str) -> std::io::Result<Dialed> {
    let _permit = gate_acquire().await;
    let addr = format!("{ip}:{}", dial_port());
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP 拨号超时"))??;
    let _ = tcp.set_nodelay(true);

    let mut ssl = client_ssl()?;
    ssl.set_hostname(host)
        .map_err(|e| io_err(format!("ECH 真名设置失败: {e}")))?;
    // 钥匙点名要 ECH（阿里 + DNSPod 并发，命中缓存秒回，不再白等 IP 解析）。
    let cfg = super::resolve::ech(ech_name).await?;
    // SAFETY: 握手前装信封；SSL_set1_ech_config_list 只读这串字节。
    unsafe {
        if boring_sys::SSL_set1_ech_config_list(ssl.as_ptr(), cfg.as_ptr(), cfg.len()) != 1 {
            return Err(io_err("ECH 公钥字节不被接受(格式非法)".to_string()));
        }
    }
    let tls = tls_handshake(ssl, tcp, "ECH ", TLS_HANDSHAKE_TIMEOUT_MS).await?;
    // 内层必须被接受：拒收时连接是外层身份（公共名），内容必不对版。
    if unsafe { boring_sys::SSL_ech_accepted(tls.ssl().as_ptr()) } != 1 {
        super::keys::invalidate(ech_name);
        return Err(io_err("ECH 内层未被接受(公钥可能过期)".to_string()));
    }
    Ok(Dialed::Tls(tls))
}

/// IP 测速专用：返回 (连接, 拨号毫秒, 排队毫秒)；计时从拿到闸门名额后起，排队不计入 latency。
pub async fn dial_one_timed(ip: &str, tls_handshake: bool) -> std::io::Result<(Dialed, u64, u64)> {
    let t_wait = std::time::Instant::now();
    let _permit = gate_acquire().await;
    let queued_ms = t_wait.elapsed().as_millis() as u64;
    let t0 = std::time::Instant::now();
    let d = dial_one_inner(ip, tls_handshake).await?;
    Ok((d, t0.elapsed().as_millis() as u64, queued_ms))
}

pub async fn dial_tls_simple(host: &str) -> std::io::Result<BoringTls> {
    let mut ssl = client_ssl()?;
    // 域名拨镜像：SNI 带 host 自身（CF 多租户靠它选站点），证书不校验。
    ssl.set_hostname(host)
        .map_err(|e| io_err(format!("SNI 设置失败: {e}")))?;
    // 镜像腿报价 h2 + HTTP/1.1：CF 系多协商出 h2，单连接多路复用（探针 mirror_h2_body_probe）。
    ssl.set_alpn_protos(b"\x02h2\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    apply_cached_session(&mut ssl, host);
    let addrs = resolve(host, 443).await?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addrs[..]),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "镜像拨号超时"))??;
    let _ = tcp.set_nodelay(true);
    tls_handshake(ssl, tcp, "镜像 ", TLS_HANDSHAKE_TIMEOUT_MS).await
}

// ---------- 公共拨号簿记：游标 / 死亡退避 / 拨号认领 / 候选表 ----------
// h2 机器人与 h1.1 通道架共用同一份状态：一台 IP 死了大家都看得见。

use crate::pool::edges;
use crate::pool::route;
use crate::util::lock;
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

pub(crate) struct SerialTab {
    /// TCP 死亡退避 60→300→1800s，拨号成功清除。
    pub(super) dead: HashMap<String, (Instant, u32)>,
    /// 串发路由（会话域+其他低频域）各一个游标；内容域不记；表序冻结不随游标重排。
    pub(super) cursor: HashMap<String, String>,
}

static SERIAL: Mutex<Option<SerialTab>> = Mutex::new(None);

/// 串发表安装（启动 bootstrap；池子 serial_load 装完路由表后调用）。
pub(crate) fn serial_install(last_ip: &[(String, String)]) {
    let mut tab = SerialTab {
        dead: HashMap::new(),
        cursor: HashMap::new(),
    };
    // 游标圈预写空记号，settings.last_ip 非空值覆盖（表外键丢弃）。
    for key in route::cursor_keys() {
        tab.cursor.insert(key, String::new());
    }
    for (key, ip) in last_ip {
        if !ip.is_empty() && tab.cursor.contains_key(key) {
            tab.cursor.insert(key.clone(), ip.clone());
        }
    }
    *lock(&SERIAL) = Some(tab);
}

/// 结果回写游标：成功驻留/失败前移/零写盘；内容域不记游标但清死亡退避与 421/超时短冷却。
pub fn cursor_note(host: &str, ip: &str, ok: bool) {
    let Some(row) = route::route_for(host) else {
        return;
    };
    let key = row.key.clone();
    let track = !row.content;
    let Some(circle) = route::dial_targets(host) else {
        return;
    };
    if circle.is_empty() {
        return;
    }
    let mut g = lock(&SERIAL);
    let Some(t) = g.as_mut() else { return };
    if ok {
        t.dead.remove(ip);
        if track {
            t.cursor.insert(key, ip.to_string());
        }
        edges::clear(ip, &row.key); // 成功只清短冷却(超时/421)；风控冷却不可清，只随时间过期
        return;
    }
    // 失败：前移到下一候选（整圈后复测）；内容域不挪游标。
    if track {
        if let Some(pos) = circle.iter().position(|p| p.ip == ip) {
            let next = &circle[(pos + 1) % circle.len()];
            t.cursor.insert(key, next.ip.clone());
        }
    }
}

/// 读游标（机器人起步用）。
pub(crate) fn cursor_for(route_key: &str) -> Option<String> {
    lock(&SERIAL)
        .as_ref()?
        .cursor
        .get(route_key)
        .cloned()
        .filter(|s| !s.is_empty())
}

/// 成功提交游标并返回全量快照（机器人落盘 settings.last_ip 用）。
pub(crate) fn cursor_commit(route_key: &str, ip: &str) -> Vec<(String, String)> {
    let mut g = lock(&SERIAL);
    let Some(t) = g.as_mut() else { return Vec::new() };
    t.cursor.insert(route_key.to_string(), ip.to_string());
    t.cursor.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// 失败前移游标到指定下一候选（物理顺序不动、零写盘）。
pub(crate) fn cursor_advance(route_key: &str, next_ip: &str) {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        t.cursor.insert(route_key.to_string(), next_ip.to_string());
    }
}

/// 测试专用：读游标驻留（内存态、零写盘）。
#[cfg(test)]
pub(crate) fn cursor_of(route_key: &str) -> Option<String> {
    lock(&SERIAL).as_ref()?.cursor.get(route_key).cloned()
}

/// 拨号认领集：同一 IP 全进程至多一条腿（跨 host 去重），窗口起拨到入库/失败；TCP 隧道腿不认领。
static DIAL_CLAIMS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// 认领拨号：false = 该 IP 已有腿在拨，本腿不出场。
pub(crate) fn claim_dial(ip: &str) -> bool {
    lock(&DIAL_CLAIMS).insert(ip.to_string())
}

/// 释放认领：入库/失败后必调。
pub(crate) fn release_dial(ip: &str) {
    lock(&DIAL_CLAIMS).remove(ip);
}

/// IP 级死亡退避（全局共享）：TCP/h2 失败即退避，60/300/1800s 递增、自动过期。
pub fn note_dead(ip: &str) {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        let n = t.dead.get(ip).map(|(_, n)| *n).unwrap_or(0) + 1;
        let secs = match n {
            1 => 60,
            2 => 300,
            _ => 1800,
        };
        t.dead
            .insert(ip.to_string(), (Instant::now() + Duration::from_secs(secs), n));
    }
}

/// 清除死亡退避：IP 建连成功即清除。
pub(crate) fn clear_dead(ip: &str) {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        t.dead.remove(ip);
    }
}

/// 清空内存游标（IP 测速后用；SERIAL.cursor 为权威，settings.json 为副本）。
pub fn clear_cursors() {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        t.cursor.clear();
    }
}

/// 是否在死亡冷却：IP 粒度，竞速与外部预检共用此口径。
pub fn dial_cooling(ip: &str) -> bool {
    let g = lock(&SERIAL);
    let Some(t) = g.as_ref() else { return false };
    let now = Instant::now();
    t.dead.get(ip).is_some_and(|(until, _)| now < *until)
}

/// 竞速候选准备：滤死亡冷却，表序输出。
pub(crate) fn dial_candidates(host: &str) -> Vec<route::NodeIp> {
    let targets = route::dial_targets(host).unwrap_or_default();
    let alive: Vec<route::NodeIp> = targets
        .iter()
        .filter(|t| !dial_cooling(&t.ip))
        .cloned()
        .collect();
    alive
}

#[cfg(test)]
#[path = "../tests/robot/hands.rs"]
pub(crate) mod tests; // 测试证书材料定位给 MITM 下载门的本机假上游复用
