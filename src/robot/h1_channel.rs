//! h1.1 通道一条龙：host → IP（先查路由表、表外才系统 DNS）→ 拨号 → 计时 →
//! hyper http1 握手 → 交通道 + 建连毫秒。只服务下载器，不碰 h2 池。
//!
//! h1.1 一条连接一次一个请求：调用方一片调一次 open()、跑完即弃。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use crate::pool::route;
use crate::robot::hands::{self as hands};
use crate::server::protocol::BoxBody;
use crate::util::LogFn;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// 一条 h1.1 通道：发送句柄 + 建连毫秒 + 实际用的 IP。
pub struct H1Channel {
    pub send: SendRequest<BoxBody>,
    pub dial_ms: u64,
    pub ip: String,
    close: Arc<tokio::sync::Notify>,
}

impl Drop for H1Channel {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

/// h1-only 拨号：ALPN 只报 http/1.1（服务器没法给 h2），SNI=host，证书不校验。
/// 表内 IP 直连拨；表外才真名解析。返回 (Dialed, 建连毫秒, 实际 IP)。
async fn dial_h1(host: &str, log: &LogFn) -> io::Result<(hands::Dialed, u64, String)> {
    let t0 = Instant::now();
    // 来源一：路由表候选 IP（并发拨，先连上的赢）。
    if let Some(targets) = route::dial_targets(host) {
        let usable: Vec<String> = targets
            .into_iter()
            .filter(|t| t.ech.is_none()) // h1.1 无 SNI 双信封，跳过 ECH 节点
            .filter(|t| !hands::dial_cooling(&t.ip))
            .map(|t| t.ip)
            .collect();
        if !usable.is_empty() {
            let mut last_err: Option<io::Error> = None;
            for ip in usable {
                match dial_h1_ip(&ip, host).await {
                    Ok((conn, ms)) => {
                        hands::cursor_note(host, &ip, true);
                        (log)(&format!("[h1通道] {host} 走表内 {ip} ({ms}ms)"));
                        return Ok((conn, ms, ip));
                    }
                    Err(e) => {
                        if is_tcp_dead(&e) {
                            hands::note_dead(&ip);
                        }
                        hands::cursor_note(host, &ip, false);
                        last_err = Some(e);
                    }
                }
            }
            // 表内有 IP 但全拨不通：直接失败，不问系统 DNS（解析还是同一批 IP）。
            return Err(last_err.unwrap_or_else(|| io_err(format!("{host} 表内 IP 全灭"))));
        }
    }
    // 来源二：表外域名 → 系统 DNS 真名拨。
    let addrs = hands::resolve(host, 443).await?;
    if addrs.is_empty() {
        return Err(io_err(format!("{host} 系统 DNS 解析为空")));
    }
    let mut ssl = hands::client_ssl()?;
    ssl.set_hostname(host)
        .map_err(|e| io_err(format!("SNI 设置失败: {e}")))?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addrs[..]),
    )
    .await
    .map_err(|_| io_err(format!("{host} 系统 DNS 拨号超时")))??;
    let _ = tcp.set_nodelay(true);
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS).await?;
    let ms = t0.elapsed().as_millis() as u64;
    (log)(&format!("[h1通道] {host} 走系统 DNS ({ms}ms)"));
    Ok((hands::Dialed::Tls(tls), ms, host.to_string()))
}

/// 按表内 IP 拨 h1.1：SNI 仍带原 host（CF 多租户靠它选站点），ALPN 只报 http/1.1。
async fn dial_h1_ip(ip: &str, host: &str) -> io::Result<(hands::Dialed, u64)> {
    let t0 = Instant::now();
    let mut ssl = hands::client_ssl()?;
    ssl.set_hostname(host)
        .map_err(|e| io_err(format!("SNI 设置失败: {e}")))?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| io_err(format!("ALPN 配置失败: {e}")))?;
    let addr = format!("{ip}:443");
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| io_err(format!("{ip} TCP 拨号超时")))??;
    let _ = tcp.set_nodelay(true);
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS).await?;
    Ok((hands::Dialed::Tls(tls), t0.elapsed().as_millis() as u64))
}

/// 开一条 h1.1 通道：拨号 → 计时 → hyper http1 握手 → 交句柄。
pub async fn open(host: &str, log: &LogFn) -> Result<H1Channel, String> {
    let (conn, dial_ms, ip) = dial_h1(host, log)
        .await
        .map_err(|e| format!("h1 拨号失败: {e}"))?;
    // 验 ALPN：只报了 http/1.1，服务器若回别的即不守约。
    if let hands::Dialed::Tls(tls) = &conn {
        let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
        if !proto.is_empty() && proto != b"http/1.1" {
            return Err(format!("h1.1 通道协商出非 h1 协议: {:?}", String::from_utf8_lossy(proto)));
        }
    }
    let (send, mut driver) = tokio::time::timeout(
        Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        hyper::client::conn::http1::handshake(TokioIo::new(conn)),
    )
    .await
    .map_err(|_| "h1.1 握手超时".to_string())?
    .map_err(|e| format!("h1.1 握手失败: {e}"))?;
    let close = Arc::new(tokio::sync::Notify::new());
    let close2 = close.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = close2.notified() => {}
            _ = &mut driver => {}
        }
        drop(driver); // 通知关闭或服务端断开即断 IO
    });
    Ok(H1Channel {
        send,
        dial_ms,
        ip,
        close,
    })
}

fn io_err(msg: String) -> io::Error {
    io::Error::other(msg)
}

fn is_tcp_dead(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe)
}

#[cfg(test)]
#[path = "../tests/robot/h1_channel.rs"]
mod tests;
