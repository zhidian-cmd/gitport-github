//! 握手执行器：默认不发 ClientHello SNI，证书按目标 host 校验；域名拨镜像由调用方自带 SNI=host。BoringSSL 造 Chrome 指纹。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use boring::ssl::{NameType, Ssl, SslContextBuilder, SslMethod, SslSession, SslVerifyMode};
use boring::x509::verify::X509CheckFlags;
use boring::x509::X509;
use rustls_native_certs::CertificateResult;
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

fn system_root_certs() -> Option<&'static [X509]> {
    static CERTS: std::sync::OnceLock<Option<Vec<X509>>> = std::sync::OnceLock::new();
    CERTS
        .get_or_init(|| {
            let mut out = Vec::new();
            let CertificateResult { certs, .. } = rustls_native_certs::load_native_certs();
            for c in certs {
                if let Ok(x) = X509::from_der(c.as_ref()) {
                    out.push(x);
                }
            }
            (!out.is_empty()).then_some(out)
        })
        .as_deref()
}

fn build_ssl_context(roots: Option<Vec<X509>>) -> std::io::Result<boring::ssl::SslContext> {
    let mut ctx_b = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| io_err(format!("BoringSSL 上下文初始化失败: {e}")))?;
    match roots {
        Some(certs) => {
            let mut sb = boring::x509::store::X509StoreBuilder::new()
                .map_err(|e| io_err(format!("根证书 store 初始化失败: {e}")))?;
            for c in certs {
                sb.add_cert(c)
                    .map_err(|e| io_err(format!("根证书载入失败: {e}")))?;
            }
            ctx_b.set_cert_store_builder(sb);
        }
        None => {
            ctx_b
                .set_default_verify_paths()
                .map_err(|e| io_err(format!("默认证书路径失败: {e}")))?;
        }
    }
    ctx_b.set_verify(SslVerifyMode::PEER);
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
    let built = build_ssl_context(system_root_certs().map(<[X509]>::to_vec))?;
    let _ = CTX.set(built);
    Ok(CTX.get().expect("上下文刚已写入"))
}

/// 证书按 verify（目标 host）校验，不发 SNI；ca_pem 为测试信任锚。
/// 域名拨号（镜像腿）需要 SNI 时由调用方拿到 Ssl 后自行 set_hostname。
fn client_ssl(verify: &str, ca_pem: Option<&str>) -> std::io::Result<Ssl> {
    let mut ssl = match ca_pem {
        None => {
            Ssl::new(default_ssl_context()?).map_err(|e| io_err(format!("Ssl 初始化失败: {e}")))?
        }
        Some(pem) => {
            let certs = X509::stack_from_pem(pem.as_bytes())
                .map_err(|e| io_err(format!("CA PEM 解析失败: {e}")))?;
            let ctx = build_ssl_context(Some(certs))?;
            Ssl::new(&ctx).map_err(|e| io_err(format!("Ssl 初始化失败: {e}")))?
        }
    };

    let param = ssl.param_mut();
    param.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
    match verify.parse::<std::net::IpAddr>() {
        Ok(ip) => param
            .set_ip(ip)
            .map_err(|e| io_err(format!("校验 IP 设置失败: {e}")))?,
        Err(_) => param
            .set_host(verify)
            .map_err(|e| io_err(format!("校验名设置失败: {e}")))?,
    }
    Ok(ssl)
}

/// 限时 TLS 握手共用尾：label 进错误文案以区分镜像腿/池腿。
async fn tls_handshake(ssl: Ssl, tcp: TcpStream, label: &str, tls_ms: u64) -> std::io::Result<BoringTls> {
    tokio::time::timeout(
        Duration::from_millis(tls_ms),
        tokio_boring::SslStreamBuilder::new(ssl, tcp).connect(),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{label}TLS 握手超时")))?
    .map_err(|e| io_err(format!("{label}TLS 握手失败: {e}")))
}

async fn tls_connect(verify: &str, tcp: TcpStream) -> std::io::Result<BoringTls> {
    let ssl = client_ssl(verify, None)?;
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

async fn gate_acquire() -> tokio::sync::SemaphorePermit<'static> {
    let gate = DIAL_GATE
        .get_or_init(|| async {
            Arc::new(tokio::sync::Semaphore::new(crate::config::DIAL_GATE_SIZE))
        })
        .await;
    gate.acquire().await.expect("信号量未关闭")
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

/// 拨一条内核：调用方持闸门名额；TCP → 可选 TLS（无 SNI，按 verify 校验）。
async fn dial_one_inner(
    ip: &str,
    verify: &str,
    tls_handshake: bool,
) -> std::io::Result<Dialed> {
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

    let tls = tls_connect(verify, tcp).await?;
    Ok(Dialed::Tls(tls))
}

/// 拨一条：TCP → 可选 TLS。带全局闸门，供常规请求走。
pub async fn dial_one(ip: &str, verify: &str, tls_handshake: bool) -> std::io::Result<Dialed> {
    let _permit = gate_acquire().await;
    dial_one_inner(ip, verify, tls_handshake).await
}

/// IP 测速专用：返回 (连接, 拨号毫秒, 排队毫秒)；计时从拿到闸门名额后起，排队不计入 latency。
pub async fn dial_one_timed(
    ip: &str,
    verify: &str,
    tls_handshake: bool,
) -> std::io::Result<(Dialed, u64, u64)> {
    let t_wait = std::time::Instant::now();
    let _permit = gate_acquire().await;
    let queued_ms = t_wait.elapsed().as_millis() as u64;
    let t0 = std::time::Instant::now();
    let d = dial_one_inner(ip, verify, tls_handshake).await?;
    Ok((d, t0.elapsed().as_millis() as u64, queued_ms))
}

pub async fn dial_tls_simple(host: &str) -> std::io::Result<BoringTls> {
    dial_tls_simple_budget(host, TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS).await
}

/// 拨号预算可调版：镜像腿拨号用 tcp 2s / tls 2s；其余调用方走 config 常数的 dial_tls_simple。
pub async fn dial_tls_simple_budget(
    host: &str,
    tcp_ms: u64,
    tls_ms: u64,
) -> std::io::Result<BoringTls> {
    let mut ssl = client_ssl(host, None)?;
    // 域名拨镜像：SNI 带 host 自身（CF 多租户靠它选站点），证书仍按 host 校验。
    ssl.set_hostname(host)
        .map_err(|e| io_err(format!("SNI 设置失败: {e}")))?;
    // 镜像腿报价 h2 + HTTP/1.1：CF 系多协商出 h2，单连接多路复用（探针 mirror_h2_body_probe）。
    ssl.set_alpn_protos(b"\x02h2\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    apply_cached_session(&mut ssl, host);
    let tcp = tokio::time::timeout(
        Duration::from_millis(tcp_ms),
        TcpStream::connect((host, 443)),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "镜像拨号超时"))??;
    let _ = tcp.set_nodelay(true);
    tls_handshake(ssl, tcp, "镜像 ", tls_ms).await
}

/// h1.1 拨号原语：ALPN 只报 http/1.1（服务器只能选它），按指定 IP 建独立
/// TLS 连接；同一 IP 连开多条即多条独立拥塞窗口。建连机器人专用。
pub async fn dial_h1_budget(
    ip: &str,
    verify: &str,
    tcp_ms: u64,
    tls_ms: u64,
) -> std::io::Result<BoringTls> {
    let mut ssl = client_ssl(verify, None)?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(tcp_ms),
        TcpStream::connect((ip, dial_port())),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "h1.1 拨号超时"))??;
    let _ = tcp.set_nodelay(true);
    let tls = tls_handshake(ssl, tcp, "h1.1 ", tls_ms).await?;
    // 快速失败：服务器不守约选了别的协议（理论上报价 h1.1 只可能回它或空）。
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if !proto.is_empty() && proto != b"http/1.1" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("上游未协商出 http/1.1(得到 {:?})", String::from_utf8_lossy(proto)),
        ));
    }
    Ok(tls)
}

/// h1.1 拨号：预算走 config 常数。
pub async fn dial_h1(ip: &str, verify: &str) -> std::io::Result<BoringTls> {
    dial_h1_budget(ip, verify, TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS).await
}

/// 带 SNI 的 h1.1 拨号原语（镜像腿专用）：SNI=host（CF 多租户靠它选站点，
/// 缺了直接拒 ClientHello），ALPN 只报 http/1.1；证书仍按 host 校验，票据
/// 缓存复用。按域名拨（DNS 解析交给系统），端口恒 443。
pub async fn dial_h1_named(host: &str, tcp_ms: u64, tls_ms: u64) -> std::io::Result<BoringTls> {
    let mut ssl = client_ssl(host, None)?;
    ssl.set_hostname(host)
        .map_err(|e| io_err(format!("SNI 设置失败: {e}")))?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    apply_cached_session(&mut ssl, host);
    let tcp = tokio::time::timeout(
        Duration::from_millis(tcp_ms),
        TcpStream::connect((host, 443)),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "镜像拨号超时"))??;
    let _ = tcp.set_nodelay(true);
    let tls = tls_handshake(ssl, tcp, "镜像 ", tls_ms).await?;
    // 快速失败：服务器不守约选了别的协议（报价 h1.1 只可能回它或空）。
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if !proto.is_empty() && proto != b"http/1.1" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("上游未协商出 http/1.1(得到 {:?})", String::from_utf8_lossy(proto)),
        ));
    }
    Ok(tls)
}

#[cfg(test)]
#[path = "../tests/pool/dial.rs"]
mod tests;
