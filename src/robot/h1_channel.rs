//! h1.1 通道：一条连接的建与用。
//!
//! 对外只做三件事：
//! - `candidate_ips(host)`：路由表候选 IP（延迟升序 + 游标置顶，滤 ECH/冷却）；表外返回 None
//! - `open_at(ip)`：按指定 IP 建通道（无 SNI、ALPN 只报 http/1.1）——补拨/探测都用它
//! - `open_by_name(host)`：表外域名走系统 DNS 真名建通道（需 SNI）
//!
//! 通道建好后 `send()` 可反复发请求（h1.1 keep-alive 串行），响应体流式交调用方。
//! 建连成功不等于能用：验活由调用方发真实请求做（失败换下一个 IP）。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use crate::pool::route;
use crate::robot::hands::{self as hands};
use crate::server::protocol::BoxBody;
use crate::util::LogFn;
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// 解析缓存有效期：TTL 内同一 host 重复建连不再问系统 DNS。
const DNS_TTL: Duration = Duration::from_secs(300);

/// 系统 DNS 解析缓存：host → (解析时刻, 地址)。解析失败不缓存，下次照常重试。
fn dns_cache() -> &'static Mutex<HashMap<String, (Instant, Vec<std::net::SocketAddr>)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Vec<std::net::SocketAddr>)>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 一条 h1.1 通道：建连毫秒 + 实际 IP + 发送句柄。Drop 即通知驱动断 IO。
pub struct H1Channel {
    pub ip: String,
    pub dial_ms: u64,
    inner: SendRequest<BoxBody>,
    close: Arc<tokio::sync::Notify>,
}

impl Drop for H1Channel {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

impl H1Channel {
    /// 发一个请求，只拿响应头（体流式交调用方）。keep-alive 下可反复调用。
    pub async fn send(
        &mut self,
        req: hyper::Request<BoxBody>,
        head_budget: Duration,
    ) -> Result<hyper::Response<Incoming>, String> {
        self.inner
            .ready()
            .await
            .map_err(|e| format!("{} 通道不可用: {e}", self.ip))?;
        tokio::time::timeout(head_budget, self.inner.send_request(req))
            .await
            .map_err(|_| format!("{} 响应头预算超时", self.ip))?
            .map_err(|e| format!("{} 请求失败: {e}", self.ip))
    }
}

/// 候选 IP：延迟升序（0 排最后）+ 游标置顶；滤掉 ECH 与冷却中的。表外返回 None。
pub fn candidate_ips(host: &str) -> Option<Vec<String>> {
    let row = route::route_for(host)?;
    let key = row.key.clone();
    let track = !row.content;
    let circle: Vec<route::NodeIp> = route::dial_targets(host)?
        .into_iter()
        .filter(|t| t.ech.is_none()) // h1.1 无 SNI 双信封，跳过 ECH 节点
        .filter(|t| !hands::dial_cooling(&t.ip))
        .collect();
    if circle.is_empty() {
        return Some(Vec::new());
    }
    let mut order: Vec<usize> = (0..circle.len()).collect();
    order.sort_by_key(|&i| {
        let l = circle[i].latency;
        (if l == 0 { u64::MAX } else { l }, i)
    });
    // 游标置顶：上次成功的 IP 先试（内容域不记游标）。
    if track {
        if let Some(ip) = hands::cursor_for(&key) {
            if let Some(pos) = circle.iter().position(|p| p.ip == ip) {
                if let Some(at) = order.iter().position(|&j| j == pos) {
                    order.remove(at);
                    order.insert(0, pos);
                }
            }
        }
    }
    Some(order.into_iter().map(|i| circle[i].ip.clone()).collect())
}

/// 按指定 IP 建 h1.1 通道：无 SNI（与 h2 通道一致，带 SNI 拨 GitHub IP 会被干扰）、
/// ALPN 只报 http/1.1、证书不校验。Host 由 HTTP 头带。
pub async fn open_at(ip: &str, log: &LogFn) -> Result<H1Channel, String> {
    let t0 = Instant::now();
    let mut ssl = hands::client_ssl().map_err(|e| format!("TLS 上下文失败: {e}"))?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| format!("ALPN 配置失败: {e}"))?;
    let addr = format!("{ip}:443");
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| format!("{ip} TCP 拨号超时"))?
    .map_err(|e| format!("{ip} TCP 连接失败: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS)
        .await
        .map_err(|e| format!("{ip} TLS 握手: {e}"))?;
    let dial_ms = t0.elapsed().as_millis() as u64;
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if !proto.is_empty() && proto != b"http/1.1" {
        return Err(format!(
            "{ip} 协商出非 h1 协议: {:?}",
            String::from_utf8_lossy(proto)
        ));
    }
    let (inner, mut driver) = tokio::time::timeout(
        Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        hyper::client::conn::http1::handshake(TokioIo::new(hands::Dialed::Tls(tls))),
    )
    .await
    .map_err(|_| format!("{ip} h1.1 握手超时"))?
    .map_err(|e| format!("{ip} h1.1 握手失败: {e}"))?;
    let close = Arc::new(tokio::sync::Notify::new());
    let close2 = close.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = close2.notified() => {}
            _ = &mut driver => {}
        }
        drop(driver);
    });
    (log)(&format!("[h1通道] {ip} 建连 {dial_ms}ms"));
    Ok(H1Channel {
        ip: ip.to_string(),
        dial_ms,
        inner,
        close,
    })
}

/// 表外域名：系统 DNS 解析后真名建通道（需 SNI，CF 多租户靠它选站点）。
pub async fn open_by_name(host: &str, log: &LogFn) -> Result<H1Channel, String> {
    // 先查缓存：TTL 内同一 host 不再问系统 DNS（补拨/扩容建连不再刷屏询问）。
    let cached = match dns_cache().lock().unwrap().get(host) {
        Some((at, addrs)) if at.elapsed() < DNS_TTL => Some(addrs.clone()),
        _ => None,
    };
    let addrs = match cached {
        Some(a) => a,
        None => {
            let a = hands::resolve(host, 443)
                .await
                .map_err(|e| format!("{host} 系统 DNS 解析失败: {e}"))?;
            if a.is_empty() {
                return Err(format!("{host} 系统 DNS 解析为空"));
            }
            dns_cache()
                .lock()
                .unwrap()
                .insert(host.to_string(), (Instant::now(), a.clone()));
            a
        }
    };
    let t0 = Instant::now();
    let mut ssl = hands::client_ssl().map_err(|e| format!("TLS 上下文失败: {e}"))?;
    ssl.set_hostname(host)
        .map_err(|e| format!("SNI 设置失败: {e}"))?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| format!("ALPN 配置失败: {e}"))?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addrs[..]),
    )
    .await
    .map_err(|_| format!("{host} 系统 DNS 拨号超时"))?
    .map_err(|e| format!("{host} 系统 DNS 连接失败: {e}"))?;
    let _ = tcp.set_nodelay(true);
    // 记真实连上的 IP（不是域名），补拨/日志都用它。
    let peer_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| host.to_string());
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS)
        .await
        .map_err(|e| format!("{host} 系统 DNS 拨号: {e}"))?;
    let dial_ms = t0.elapsed().as_millis() as u64;
    let (inner, mut driver) = tokio::time::timeout(
        Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        hyper::client::conn::http1::handshake(TokioIo::new(hands::Dialed::Tls(tls))),
    )
    .await
    .map_err(|_| format!("{host} h1.1 握手超时"))?
    .map_err(|e| format!("{host} h1.1 握手失败: {e}"))?;
    let close = Arc::new(tokio::sync::Notify::new());
    let close2 = close.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = close2.notified() => {}
            _ = &mut driver => {}
        }
        drop(driver);
    });
    (log)(&format!("[h1通道] {host} 走系统 DNS 建连 {dial_ms}ms ({peer_ip})"));
    Ok(H1Channel {
        ip: peer_ip,
        dial_ms,
        inner,
        close,
    })
}

#[cfg(test)]
#[path = "../tests/robot/h1_channel.rs"]
mod tests;
