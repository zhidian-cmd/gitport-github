//! h1.1 通道一条龙：host → 候选 IP（先查路由表、表外才系统 DNS）→ 拨号（ALPN 只报
//! http/1.1）→ 计时 → hyper http1 握手 → 发真实请求当验活。
//!
//! 按 host 分类（与 h2 共用 host_class）：
//! - 会话域（github.com 等）：按延迟升序串行逐个试；握手成功不等于能用，拿真实请求
//!   验活，卡住超时换下一个（并记死亡退避）。
//! - 内容域（release-assets 等要抢速度的资产域）：并发拨多个 IP，谁先拿到可用响应头
//!   谁赢、其余当场掐断；赢家继续读体，输家只亏了建连不吃带宽。
//! h1.1 一条连接一次一个请求：每片一次 open + 一次请求，跑完即弃。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use crate::pool::route;
use crate::robot::hands::{self as hands};
use crate::robot::{host_class, HostClass};
use crate::server::protocol::BoxBody;
use crate::util::LogFn;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// 一次成功取片的结果：状态、头、体、建连毫秒、实际 IP。
pub struct Fetched {
    pub status: hyper::StatusCode,
    pub headers: hyper::HeaderMap,
    pub body: Bytes,
    pub dial_ms: u64,
    pub ip: String,
}

/// 一条 h1.1 通道：发送句柄 + 建连毫秒 + 实际用的 IP。Drop 即通知驱动断 IO。
struct H1Channel {
    send: SendRequest<BoxBody>,
    dial_ms: u64,
    close: Arc<tokio::sync::Notify>,
}

impl Drop for H1Channel {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

/// 候选 IP 顺序：延迟升序（0 排最后）+ 游标置顶；滤掉 ECH 与冷却中的。
fn ordered_ips(host: &str) -> Option<Vec<String>> {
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

/// 按单个 IP 开 h1.1 通道：ALPN 只报 http/1.1、SNI=host、证书不校验。
async fn open_on_ip(ip: &str, host: &str) -> io::Result<H1Channel> {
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
    let dial_ms = t0.elapsed().as_millis() as u64;
    // 验 ALPN：只报了 http/1.1，服务器若回别的即不守约。
    let proto = tls.ssl().selected_alpn_protocol().unwrap_or_default();
    if !proto.is_empty() && proto != b"http/1.1" {
        return Err(io_err(format!(
            "协商出非 h1 协议: {:?}",
            String::from_utf8_lossy(proto)
        )));
    }
    let (send, mut driver) = tokio::time::timeout(
        Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        hyper::client::conn::http1::handshake(TokioIo::new(hands::Dialed::Tls(tls))),
    )
    .await
    .map_err(|_| io_err("h1.1 握手超时".to_string()))?
    .map_err(|e| io_err(format!("h1.1 握手失败: {e}")))?;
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
        close,
    })
}

/// 竞速赢家：响应头 + 还活着的通道（赢家在这条通道上继续读体）。
struct HeadWin {
    resp: hyper::Response<hyper::body::Incoming>,
    dial_ms: u64,
    ip: String,
    /// 通道整体持有到读体结束（其 Drop 才断连接）。
    _ch: H1Channel,
}

/// 在单个 IP 上拨号 + 发请求，只拿到响应头就返回（不读体）。
/// 竞速拿到响应头才需要读体；串行也用它，随后统一读体。
async fn open_and_send(
    ip: &str,
    host: &str,
    req: hyper::Request<BoxBody>,
    head_budget: Duration,
) -> Result<HeadWin, String> {
    let mut ch = open_on_ip(ip, host)
        .await
        .map_err(|e| format!("{ip} 拨号: {e}"))?;
    ch.send
        .ready()
        .await
        .map_err(|e| format!("{ip} 通道不可用: {e}"))?;
    let resp = tokio::time::timeout(head_budget, ch.send.send_request(req))
        .await
        .map_err(|_| format!("{ip} 响应头预算超时"))?
        .map_err(|e| format!("{ip} 请求失败: {e}"))?;
    Ok(HeadWin {
        resp,
        dial_ms: ch.dial_ms,
        ip: ip.to_string(),
        _ch: ch,
    })
}

/// 读完响应体，组 Fetched。
async fn read_body(
    win: HeadWin,
    body_budget: Duration,
) -> Result<Fetched, String> {
    let HeadWin {
        resp,
        dial_ms,
        ip,
        _ch,
    } = win;
    let (parts, body) = resp.into_parts();
    let body = tokio::time::timeout(body_budget, body.collect())
        .await
        .map_err(|_| format!("{ip} 体预算超时"))?
        .map_err(|e| format!("{ip} 体流错误: {e}"))?
        .to_bytes();
    Ok(Fetched {
        status: parts.status,
        headers: parts.headers,
        body,
        dial_ms,
        ip,
    })
}

/// 一个 IP：拨号 → 请求 → 读完体（串行用）。
async fn fetch_on_ip(
    ip: &str,
    host: &str,
    req: hyper::Request<BoxBody>,
    head_budget: Duration,
    body_budget: Duration,
) -> Result<Fetched, String> {
    let win = open_and_send(ip, host, req, head_budget).await?;
    read_body(win, body_budget).await
}

/// 表外域名：系统 DNS 真名拨一次，发请求读完整体。
async fn fetch_by_name(
    host: &str,
    req: hyper::Request<BoxBody>,
    log: &LogFn,
    head_budget: Duration,
    body_budget: Duration,
) -> Result<Fetched, String> {
    let addrs = hands::resolve(host, 443)
        .await
        .map_err(|e| format!("{host} 系统 DNS 解析失败: {e}"))?;
    if addrs.is_empty() {
        return Err(format!("{host} 系统 DNS 解析为空"));
    }
    let t0 = Instant::now();
    let mut ssl = hands::client_ssl().map_err(|e| format!("{host} TLS 上下文失败: {e}"))?;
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
    let tls = hands::tls_handshake(ssl, tcp, "", TLS_HANDSHAKE_TIMEOUT_MS)
        .await
        .map_err(|e| format!("{host} 系统 DNS 拨号: {e}"))?;
    let dial_ms = t0.elapsed().as_millis() as u64;
    let (send, mut driver) = tokio::time::timeout(
        Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        hyper::client::conn::http1::handshake(TokioIo::new(hands::Dialed::Tls(tls))),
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
        drop(driver);
    });
    let mut ch = H1Channel {
        send,
        dial_ms,
        close,
    };
    ch.send
        .ready()
        .await
        .map_err(|e| format!("{host} 通道不可用: {e}"))?;
    let resp = tokio::time::timeout(head_budget, ch.send.send_request(req))
        .await
        .map_err(|_| format!("{host} 响应头预算超时"))?
        .map_err(|e| format!("{host} 请求失败: {e}"))?;
    let (parts, body) = resp.into_parts();
    let body = tokio::time::timeout(body_budget, body.collect())
        .await
        .map_err(|_| format!("{host} 体预算超时"))?
        .map_err(|e| format!("{host} 体流错误: {e}"))?
        .to_bytes();
    (log)(&format!("[h1通道] {host} 走系统 DNS (建连 {dial_ms}ms)"));
    Ok(Fetched {
        status: parts.status,
        headers: parts.headers,
        body,
        dial_ms,
        ip: host.to_string(),
    })
}

/// 一条龙取片：按延迟升序逐个 IP 试真实请求，拿到响应头即交付；失败换下一个。
/// 表内全灭或表外 → 系统 DNS 真名拨一次。build_req 每次试 IP 都重建请求。
pub async fn fetch<F>(
    host: &str,
    build_req: F,
    log: &LogFn,
    head_budget: Duration,
    body_budget: Duration,
) -> Result<Fetched, String>
where
    F: Fn() -> Result<hyper::Request<BoxBody>, String>,
{
    // 来源一：路由表候选 IP。
    if let Some(ips) = ordered_ips(host) {
        if ips.is_empty() {
            // 表内有行但候选全在冷却：不问系统 DNS，直接失败。
            return Err(format!("{host} 候选 IP 全部冷却中"));
        }
        // 内容域（资产域）要抢速度：多 IP 并发拨，首胜即收。
        if matches!(host_class(host), HostClass::Content | HostClass::Download) {
            return race(ips, host, &build_req, log, head_budget, body_budget).await;
        }
        // 会话域：按延迟升序串行逐个试。
        let mut last: Option<String> = None;
        for ip in ips {
            let req = build_req()?;
            match fetch_on_ip(&ip, host, req, head_budget, body_budget).await {
                // 2xx/3xx 才算这个 IP 可用；4xx/5xx（风控/限流/坏网关）当失败换下一个。
                Ok(f) if f.status.is_success() || f.status.is_redirection() => {
                    hands::cursor_note(host, &ip, true);
                    (log)(&format!(
                        "[h1通道] {host} 走表内 {} (建连 {}ms)",
                        f.ip, f.dial_ms
                    ));
                    return Ok(f);
                }
                Ok(f) => {
                    let e = format!("{ip} 状态 {}", f.status);
                    (log)(&format!("[h1通道] {host} {e}, 换下一个 IP"));
                    last = Some(e);
                }
                Err(e) => {
                    hands::note_dead(&ip);
                    hands::cursor_note(host, &ip, false);
                    (log)(&format!("[h1通道] {host} {e}, 换下一个 IP"));
                    last = Some(e);
                }
            }
        }
        return Err(last.unwrap_or_else(|| format!("{host} 表内 IP 全灭")));
    }
    // 来源二：表外域名 → 系统 DNS 真名拨。
    fetch_by_name(host, build_req()?, log, head_budget, body_budget).await
}

/// 内容域竞速：每个 IP 各开一条 h1.1 通道并发发请求，谁先拿到可用响应头谁赢，
/// 其余当场掐断（只亏建连不吃带宽），赢家在自己通道上读完体。
async fn race<F>(
    ips: Vec<String>,
    host: &str,
    build_req: &F,
    log: &LogFn,
    head_budget: Duration,
    body_budget: Duration,
) -> Result<Fetched, String>
where
    F: Fn() -> Result<hyper::Request<BoxBody>, String>,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<HeadWin, (String, String)>>(ips.len());
    let mut handles = Vec::new();
    for ip in ips.iter() {
        let req = build_req()?;
        let tx = tx.clone();
        let host = host.to_string();
        let ip = ip.clone();
        handles.push(tokio::spawn(async move {
            let r = open_and_send(&ip, &host, req, head_budget)
                .await
                .map_err(|e| (ip, e));
            let _ = tx.send(r).await;
        }));
    }
    drop(tx);
    (log)(&format!("[h1通道] {host} {} 路并发竞速", ips.len()));
    let mut last: Option<String> = None;
    let mut winner: Option<HeadWin> = None;
    while let Some(r) = rx.recv().await {
        match r {
            // 2xx/3xx 才算可用；4xx/5xx 当失败继续等别的 IP。
            Ok(win) if win.resp.status().is_success() || win.resp.status().is_redirection() => {
                winner = Some(win);
                break;
            }
            Ok(win) => {
                let e = format!("{} 状态 {}", win.ip, win.resp.status());
                last = Some(e);
            }
            Err((ip, e)) => {
                hands::note_dead(&ip);
                (log)(&format!("[h1通道] {host} {ip} {e}"));
                last = Some(format!("{ip} {e}"));
            }
        }
    }
    for h in &handles {
        h.abort(); // 赢家已定，其余当场掐断
    }
    let win = winner.ok_or_else(|| last.unwrap_or_else(|| format!("{host} 并发全灭")))?;
    let f = read_body(win, body_budget).await?;
    hands::cursor_note(host, &f.ip, true);
    (log)(&format!(
        "[h1通道] {host} 竞速胜出 {} (建连 {}ms)",
        f.ip, f.dial_ms
    ));
    Ok(f)
}

fn io_err(msg: String) -> io::Error {
    io::Error::other(msg)
}

#[cfg(test)]
#[path = "../tests/robot/h1_channel.rs"]
mod tests;
