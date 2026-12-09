//! h2 通道：一条连接的建与用（下载器固定 h2，不适配 h1.1）。
//!
//! 对外只做三件事：
//! - `candidate_ips(host)`：路由表候选 IP（延迟升序 + 游标置顶，滤 ECH/冷却）；表外返回 None
//! - `open_at(ip)`：按指定 IP 建通道（无 SNI）——补拨/探测都用它
//! - `open_by_name(host)`：表外域名走系统 DNS 真名建通道（需 SNI）
//!
//! ALPN 不单独压——吃 hands 上下文默认（h2+h1 都报，h2 在前），握手后核对协商
//! 结果：必须 h2，空/非 h2 一律报错该源出局（fail-fast，只支持 h1.1 的服务器不可用）。
//! 连接本体 = H2Link（工厂独持，Drop 断连接）；通道 = 连接上的流，持 tx 克隆即可
//! 开流（SendRequest 可克隆）。窗口流/连接两级顶格（同池子 robot::h2_from_dialed）。
//! 建连成功不等于能用：验活由调用方发真实请求做（失败换下一个 IP）。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use crate::pool::route;
use crate::robot::hands::{self as hands};
use crate::server::protocol::BoxBody;
use crate::util::LogFn;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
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

/// 窗口顶格值：2^31−1 = h2 MAX_WINDOW_SIZE（仅是在途额度、不预分配内存，同池子）。
const H2_WINDOW: u32 = i32::MAX as u32;

/// 一条 h2 连接：建连毫秒 + 实际 IP + 主发送句柄。工厂独持；Drop 即通知驱动断 IO。
/// 通道不持 H2Link——只克隆 tx（= 在这条连接上开一条流）。
pub struct H2Link {
    pub ip: String,
    pub dial_ms: u64,
    /// 主发送句柄：克隆即在连接上开一条新流。
    pub(crate) tx: SendRequest<BoxBody>,
    close: Arc<tokio::sync::Notify>,
}

impl Drop for H2Link {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

impl H2Link {
    /// 发一个请求，只拿响应头（体流式交调用方）。同一条连接可串行反复调用。
    pub async fn send(
        &mut self,
        req: hyper::Request<BoxBody>,
        head_budget: Duration,
    ) -> Result<hyper::Response<Incoming>, String> {
        self.tx
            .ready()
            .await
            .map_err(|e| format!("{} 通道不可用: {e}", self.ip))?;
        tokio::time::timeout(head_budget, self.tx.send_request(req))
            .await
            .map_err(|_| format!("{} 响应头预算超时", self.ip))?
            .map_err(|e| format!("{} 请求失败: {e}", self.ip))
    }
}

/// h2 握手（窗口顶格）+ 驱动任务；返回主发送句柄。TLS 层 ALPN 核对由调用方做。
async fn h2_handshake(
    io: hands::Dialed,
    ip: &str,
) -> Result<(SendRequest<BoxBody>, Arc<tokio::sync::Notify>), String> {
    let mut b = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    b.initial_stream_window_size(H2_WINDOW) // 流级顶格
        .initial_connection_window_size(H2_WINDOW); // 连接级顶格（所有流共享）
    let (tx, mut driver) = tokio::time::timeout(
        Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        b.handshake(TokioIo::new(io)),
    )
    .await
    .map_err(|_| format!("{ip} h2 握手超时"))?
    .map_err(|e| format!("{ip} h2 握手失败: {e}"))?;
    let close = Arc::new(tokio::sync::Notify::new());
    let close2 = close.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = close2.notified() => {}
            _ = &mut driver => {}
        }
        drop(driver);
    });
    Ok((tx, close))
}

/// 协商结果核对：必须是 h2（空 = 服务器无视 ALPN，按 h1 论，杀）。
fn require_h2(ip: &str, tls: &hands::BoringTls) -> Result<(), String> {
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if proto != b"h2" {
        return Err(format!(
            "{ip} 协商出非 h2 协议: {:?}（固定 h2，该源出局）",
            String::from_utf8_lossy(proto)
        ));
    }
    Ok(())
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

/// 按指定 IP 建 h2 通道：无 SNI（与池子一致，带 SNI 拨 GitHub IP 会被干扰）、
/// 证书不校验。Host 由 HTTP :authority 带（请求用绝对 URI）。
pub async fn open_at(ip: &str) -> Result<H2Link, String> {
    let t0 = Instant::now();
    let ssl = hands::client_ssl().map_err(|e| format!("TLS 上下文失败: {e}"))?;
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
    require_h2(ip, &tls)?;
    let dial_ms = t0.elapsed().as_millis() as u64;
    let (tx, close) = h2_handshake(hands::Dialed::Tls(tls), ip).await?;
    Ok(H2Link {
        ip: ip.to_string(),
        dial_ms,
        tx,
        close,
    })
}

/// 表外域名：镜像站走 DNS 记忆直拨（并发取最快），其余四路解析现拨。
pub async fn open_by_name(host: &str, log: &LogFn) -> Result<H2Link, String> {
    if worker_mirror_host(host) {
        return open_mirror(host, log).await;
    }
    // 非镜像：四路并发解析（系统 DNS + 三家 DoH），5 分钟内存缓存，串行拨。
    let cached = match dns_cache().lock().unwrap().get(host) {
        Some((at, addrs)) if at.elapsed() < DNS_TTL => Some(addrs.clone()),
        _ => None,
    };
    let addrs = match cached {
        Some(a) => a,
        None => {
            let a = hands::resolve_quad(host, 443).await;
            if a.is_empty() {
                return Err(format!("{host} 系统 DNS 与 DoH 均未给出可用地址"));
            }
            dns_cache()
                .lock()
                .unwrap()
                .insert(host.to_string(), (Instant::now(), a.clone()));
            a
        }
    };
    let t0 = Instant::now();
    let mut ssl = hands::client_ssl().map_err(|e| format!("{host} TLS 上下文失败: {e}"))?;
    ssl.set_hostname(host)
        .map_err(|e| format!("{host} SNI 设置失败: {e}"))?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect(&addrs[..]),
    )
    .await
    .map_err(|_| format!("{host} 候选地址拨号超时"))?
    .map_err(|e| format!("{host} 候选地址连接失败: {e}"))?;
    let _ = tcp.set_nodelay(true);
    // 记真实连上的 IP（不是域名），补拨/日志都用它。
    let peer_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| host.to_string());
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS)
        .await
        .map_err(|e| format!("{host} 拨号: {e}"))?;
    require_h2(&peer_ip, &tls)?;
    let dial_ms = t0.elapsed().as_millis() as u64;
    let (tx, close) = h2_handshake(hands::Dialed::Tls(tls), &peer_ip).await?;
    Ok(H2Link {
        ip: peer_ip,
        dial_ms,
        tx,
        close,
    })
}

/// 镜像站：settings 记忆直拨（并发取最快），失败剔除+四路刷新，再不行报错。
async fn open_mirror(host: &str, log: &LogFn) -> Result<H2Link, String> {
    let memo = crate::settings::dns_memo_ips(host);
    if !memo.is_empty() {
        match dial_race(host, &memo, log.clone()).await {
            Ok(ch) => return Ok(ch),
            Err(failed) => {
                (log)(&format!(
                    "[下载器] {host} 记忆 IP 拨号失败 {failed:?}，剔除后刷新"
                ));
                for ip in &failed {
                    let _ = crate::settings::dns_memo_evict_ip(host, ip);
                }
            }
        }
    }
    // 四路并发解析（系统 DNS + 三家 DoH）→ 记忆落盘（封顶 8 个）→ 再拨。
    let ips: Vec<String> = hands::resolve_quad_str(host).await.into_iter().take(8).collect();
    if ips.is_empty() {
        return Err(format!("{host} 系统 DNS 与 DoH 均未给出可用地址"));
    }
    let _ = crate::settings::set_dns_memo_ips(host, ips.clone());
    (log)(&format!("[下载器] {host} 解析记忆落盘 {} 个 IP", ips.len()));
    dial_race(host, &ips, log.clone())
        .await
        .map_err(|_| format!("{host} 全部候选 IP 拨号均失败"))
}

/// 并发拨一组 IP（SNI=host，证书校验同现状），最快成功胜；失败 IP 收集返回。
async fn dial_race(
    host: &str,
    ips: &[String],
    log: LogFn,
) -> Result<H2Link, Vec<String>> {
    use futures_util::future::select_all;
    let mut futs: Vec<_> = ips
        .iter()
        .map(|ip| {
            let ip = ip.clone();
            let host = host.to_string();
            Box::pin(async move { let r = dial_addr(&host, &ip).await; (ip, r) })
        })
        .collect();
    let mut failed: Vec<String> = Vec::new();
    loop {
        let ((ip, res), _idx, rest) = select_all(futs).await;
        match res {
            Ok(ch) => return Ok(ch),
            Err(e) => {
                (log)(&format!("[h2通道] {host} 候选 {ip} 拨号失败: {e}"));
                failed.push(ip);
                futs = rest;
                if futs.is_empty() {
                    return Err(failed);
                }
            }
        }
    }
}

/// 单 IP 建连：TCP → TLS(SNI=host，证书校验) → h2 握手 → H2Link。
async fn dial_addr(host: &str, ip: &str) -> Result<H2Link, String> {
    let t0 = Instant::now();
    let mut ssl = hands::client_ssl().map_err(|e| format!("{ip} TLS 上下文失败: {e}"))?;
    ssl.set_hostname(host)
        .map_err(|e| format!("{ip} SNI 设置失败: {e}"))?;
    let tcp = tokio::time::timeout(
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
        TcpStream::connect((ip, 443)),
    )
    .await
    .map_err(|_| format!("{ip} TCP 拨号超时"))?
    .map_err(|e| format!("{ip} TCP 连接失败: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS)
        .await
        .map_err(|e| format!("{ip} TLS 握手: {e}"))?;
    require_h2(ip, &tls)?;
    let dial_ms = t0.elapsed().as_millis() as u64;
    let (tx, close) = h2_handshake(hands::Dialed::Tls(tls), ip).await?;
    Ok(H2Link {
        ip: ip.to_string(),
        dial_ms,
        tx,
        close,
    })
}

/// 是否镜像注册表内启用中的主机（DNS 记忆只落这些）。
fn worker_mirror_host(host: &str) -> bool {
    crate::settings::worker_mirrors().iter().any(|w| {
        w.on
            && !w.invalid && {
                let h = w
                    .url
                    .split_once("://")
                    .map(|(_, r)| r)
                    .unwrap_or(&w.url)
                    .split('/')
                    .next()
                    .unwrap_or("");
                h.eq_ignore_ascii_case(host)
            }
    })
}

#[cfg(test)]
#[path = "../tests/robot/h2_channel.rs"]
mod tests;
