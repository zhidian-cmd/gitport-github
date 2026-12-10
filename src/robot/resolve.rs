//! 聚合第三方域名解析：对外点名要什么就问什么。
//! 要 IP 走 ips()（系统 DNS + 三家 DoH 四路并发，去重滤内网/保留地址，端口恒 443）；
//! 要 ECH 钥匙走 ech()（阿里 + DNSPod 两家 DoH 先到先用，按名缓存半小时）；
//! 系统 DNS 单独走 system()（镜像拨号/代理直拨用）。robot 与 server 共用。
//! TLS 传输工具（client_ssl/tls_handshake）借自 hands——拨号公用，住在那边。

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use boring::base64::decode_block;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

use super::hands::{client_ssl, io_err, tls_handshake};

// ---- 入口 ----

/// 点名要 IP：系统 DNS + 三家 DoH 四路并发，去重合并为 SocketAddr 列表，端口恒 443。
pub(crate) async fn ips(host: &str) -> Vec<SocketAddr> {
    use futures_util::future::join_all;
    let mut futs: Vec<
        std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<IpAddr>, String>> + Send>,
        >,
    > = vec![Box::pin(async move {
        system(host, 443)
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
        .map(|ip| SocketAddr::new(ip, 443))
        .collect()
}

/// 点名要 ECH 公钥：缓存命中直接还；未命中 DoH 实拉（阿里失败退 DNSPod）。
pub(crate) async fn ech(name: &str) -> std::io::Result<Vec<u8>> {
    if let Some(cfg) = cache_get(name) {
        return Ok(cfg);
    }
    let cfg = fetch(name).await?;
    lock_cache().insert(name.to_string(), (Instant::now(), cfg.clone()));
    Ok(cfg)
}

/// 公钥作废（握手后服务器拒收内层时由拨号方调用）：下次拨号重新实拉。
pub fn invalidate(name: &str) {
    lock_cache().remove(name);
}

/// 统一系统 DNS 解析入口：域名 → 过滤内网/保留地址后的 IP 列表；5s 超时。
/// 所有按域名拨（查系统 DNS 来源）的地方共用这一道工序。
pub(crate) async fn system(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let addr = format!("{host}:{port}");
    let lookup =
        tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(&addr)).await;
    match lookup {
        Err(_) => Err(io_err(format!("系统 DNS 解析超时: {host}"))),
        Ok(Err(e)) => Err(io_err(format!("系统 DNS 解析失败: {host}: {e}"))),
        Ok(Ok(it)) => {
            let addrs: Vec<SocketAddr> = it.filter(|a| !bogon_addr(a.ip())).collect();
            if addrs.is_empty() {
                Err(io_err(format!("{host} 解析到内网/保留地址, 拒拨")))
            } else {
                Ok(addrs)
            }
        }
    }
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
/// ips()（type 1 取 A 记录）与 ech()（type 65 取 ECH 公钥）共用同一传输。
async fn doh_json_query(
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
        Duration::from_millis(TCP_CONNECT_TIMEOUT_MS),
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
) -> Result<Vec<IpAddr>, String> {
    let body = doh_json_query(ip, sni, path, name, 1).await?;
    parse_doh_json(&body)
}

/// DoH JSON 应答公共骨架：Status 非 0 报错；Answer[] 里挑出 rr 类型的 data 串。
/// A 记录与 ECH 钥匙两个解析器共用同一纪律；ips() 侧的错误会被静默丢弃，仅钥匙路径对外可见。
fn doh_answer_datas(body: &str, rr: u16) -> Result<Vec<String>, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("JSON 不完整({e})"))?;
    if v.get("Status").and_then(|s| s.as_i64()) != Some(0) {
        return Err(format!("Status 非 0({:?})", v.get("Status")));
    }
    let answers = v
        .get("Answer")
        .and_then(|a| a.as_array())
        .ok_or("无 Answer 段(NODATA)")?;
    Ok(answers
        .iter()
        .filter(|a| a.get("type").and_then(|t| t.as_i64()) == Some(i64::from(rr)))
        .filter_map(|a| a.get("data").and_then(|d| d.as_str()).map(str::to_string))
        .collect())
}

/// 解析 DoH JSON 应答：A 记录（type 1）→ IPv4 列表。
fn parse_doh_json(body: &str) -> Result<Vec<IpAddr>, String> {
    Ok(doh_answer_datas(body, 1)?
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect())
}

/// 多源合并：bogon 过滤 + 按 IP 去重（顺序=来源先后）。
fn merge_addrs(sources: Vec<Vec<IpAddr>>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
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

// ---- ECH 钥匙：问钥匙铺域名的 HTTPS(type65) 记录解析出 ech 公钥，按名缓存半小时 ----

const CACHE_TTL: Duration = Duration::from_secs(30 * 60);

/// (IP, TLS 握手时报的 SNI, DoH JSON 接口路径)。都不在污染名单上。
const SERVERS: [(&str, &str, &str); 2] = [
    ("223.5.5.5", "dns.alidns.com", "/resolve"),
    ("120.53.53.53", "dopub.dnspod.cn", "/dns-query"),
];

static CACHE: LazyLock<Mutex<HashMap<String, (Instant, Vec<u8>)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock_cache() -> std::sync::MutexGuard<'static, HashMap<String, (Instant, Vec<u8>)>> {
    crate::util::lock(&CACHE)
}

fn cache_get(name: &str) -> Option<Vec<u8>> {
    lock_cache().get(name).and_then(|(at, cfg)| {
        if at.elapsed() < CACHE_TTL {
            Some(cfg.clone())
        } else {
            None
        }
    })
}

/// 两家 DoH 并发取钥匙，先到先用；全灭汇总各家原因（原串行实现末家错误会盖掉前家）。
async fn fetch(name: &str) -> std::io::Result<Vec<u8>> {
    use futures_util::future::select_all;
    let mut futs: Vec<_> = SERVERS
        .iter()
        .map(|&(ip, sni, path)| {
            let name = name.to_string();
            Box::pin(async move {
                doh_get(ip, sni, path, &name)
                    .await
                    .map_err(|e| format!("{ip}: {e}"))
            })
        })
        .collect();
    let mut errs: Vec<String> = Vec::new();
    while !futs.is_empty() {
        let (res, _idx, rest) = select_all(futs).await;
        futs = rest;
        match res {
            Ok(cfg) => return Ok(cfg),
            Err(e) => errs.push(e),
        }
    }
    Err(std::io::Error::other(format!(
        "DoH 全灭({name}): {}",
        errs.join("; ")
    )))
}

/// 直连一家 DoH（type 65 HTTPS 记录）：传输走 doh_json_query，这里只管解析。
async fn doh_get(ip: &str, sni: &str, path: &str, name: &str) -> std::io::Result<Vec<u8>> {
    let body = doh_json_query(ip, sni, path, name, 65)
        .await
        .map_err(std::io::Error::other)?;
    ech_from_json(&body).map_err(|e| std::io::Error::other(format!("DoH 解析失败: {e}")))
}

/// 纯解析：DoH JSON 正文 → ech 公钥字节。可测。
fn ech_from_json(body: &str) -> Result<Vec<u8>, String> {
    for data in doh_answer_datas(body, 65)? {
        if let Some(cfg) = ech_from_record(&data)? {
            return Ok(cfg);
        }
    }
    Err("HTTPS 记录里没有 ech 参数".into())
}

/// 单条记录 `1 . alpn=h2 ech=BASE64 ipv4hint=...` → ech 字节；无参数回 None。
fn ech_from_record(data: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(pos) = data.find("ech=") else {
        return Ok(None);
    };
    let rest = &data[pos + 4..];
    let token = rest.split_whitespace().next().unwrap_or("");
    if token.is_empty() {
        return Err("ech 参数为空".into());
    }
    let b64 = token.trim_matches(|c| c == '"' || c == '\'');
    let bytes = decode_block(b64).map_err(|e| format!("ech base64 解码失败({e})"))?;
    if bytes.is_empty() {
        return Err("ech 解出空字节".into());
    }
    Ok(Some(bytes))
}

#[cfg(test)]
#[path = "../tests/robot/resolve_ech.rs"]
mod resolve_ech_tests;
