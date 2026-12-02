//! DoH 取公共钥匙：问钥匙铺域名（如 cloudflare-ech.com）的 HTTPS(type65)
//! 记录，解析出 ech 公钥字节。纯通用服务——给个名字还一把钥匙，按名字缓存
//! 半小时；谁标了 `ech` 谁来要，本模块不认识任何具体站点。
//! 通道走 boring h1.1 直连（证书不校验），阿里主查、DNSPod 备查。

use boring::base64::decode_block;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::hands;

const CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const TCP_MS: u64 = 3000;
const TLS_MS: u64 = 3000;
const READ_MS: u64 = 5000;

/// (IP, TLS 握手时报的 SNI, DoH JSON 接口路径)。都不在污染名单上。
const SERVERS: [(&str, &str, &str); 2] = [
    ("223.5.5.5", "dns.alidns.com", "/resolve"),
    ("120.53.53.53", "dopub.dnspod.cn", "/dns-query"),
];

static CACHE: Mutex<Option<HashMap<String, (Instant, Vec<u8>)>>> = Mutex::new(None);

fn lock_cache() -> std::sync::MutexGuard<'static, Option<HashMap<String, (Instant, Vec<u8>)>>> {
    crate::util::lock(&CACHE)
}

fn cache_get(name: &str) -> Option<Vec<u8>> {
    lock_cache().as_ref().and_then(|m| {
        m.get(name).and_then(|(at, cfg)| {
            if at.elapsed() < CACHE_TTL {
                Some(cfg.clone())
            } else {
                None
            }
        })
    })
}

/// 公钥作废（握手后服务器拒收内层时由拨号方调用）：下次拨号重新实拉。
pub fn invalidate(name: &str) {
    if let Some(m) = lock_cache().as_mut() {
        m.remove(name);
    }
}

/// 钥匙查询入口：缓存命中直接还；未命中 DoH 实拉（阿里失败退 DNSPod）。
pub async fn ech_config(name: &str) -> std::io::Result<Vec<u8>> {
    if let Some(cfg) = cache_get(name) {
        return Ok(cfg);
    }
    let cfg = fetch(name).await?;
    let g = &mut *lock_cache();
    g.get_or_insert_with(HashMap::new)
        .insert(name.to_string(), (Instant::now(), cfg.clone()));
    Ok(cfg)
}

async fn fetch(name: &str) -> std::io::Result<Vec<u8>> {
    let mut last: Option<String> = None;
    for (ip, sni, path) in SERVERS {
        match doh_get(ip, sni, path, name).await {
            Ok(cfg) => return Ok(cfg),
            Err(e) => last = Some(format!("{ip}: {e}")),
        }
    }
    Err(std::io::Error::other(format!(
        "DoH 全灭({name}): {}",
        last.unwrap_or_default()
    )))
}

/// 直连一家 DoH：TCP → TLS(SNI=sni, ALPN h1.1, 证书不校验) → GET → 读到关。
async fn doh_get(ip: &str, sni: &str, path: &str, name: &str) -> std::io::Result<Vec<u8>> {
    let _permit = hands::gate_acquire().await;
    let addr = format!("{ip}:443");
    let tcp = tokio::time::timeout(Duration::from_millis(TCP_MS), TcpStream::connect(&addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DoH TCP 超时"))??;
    let _ = tcp.set_nodelay(true);

    let mut ssl = hands::client_ssl()?;
    ssl.set_hostname(sni)
        .map_err(|e| std::io::Error::other(format!("DoH SNI 设置失败: {e}")))?;
    ssl.set_alpn_protos(b"\x08http/1.1")
        .map_err(|e| std::io::Error::other(format!("DoH ALPN 配置失败: {e}")))?;
    let mut tls = hands::tls_handshake(ssl, tcp, "DoH ", TLS_MS).await?;

    let req = format!(
        "GET {path}?name={name}&type=65 HTTP/1.1\r\nHost: {sni}\r\nAccept: application/dns-json\r\nUser-Agent: gitport-doh\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await?;
    let raw = tokio::time::timeout(Duration::from_millis(READ_MS), async {
        let mut buf = Vec::with_capacity(2048);
        tls.read_to_end(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DoH 响应超时"))??;

    let text = String::from_utf8_lossy(&raw);
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .ok_or_else(|| std::io::Error::other("DoH 响应无正文"))?;
    ech_from_json(body)
        .map_err(|e| std::io::Error::other(format!("DoH 解析失败: {e}")))
}

/// 纯解析：DoH JSON 正文 → ech 公钥字节。可测。
fn ech_from_json(body: &str) -> Result<Vec<u8>, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("JSON 不完整({e})"))?;
    if v.get("Status").and_then(|s| s.as_i64()) != Some(0) {
        return Err(format!("Status 非 0({:?})", v.get("Status")));
    }
    let answers = v
        .get("Answer")
        .and_then(|a| a.as_array())
        .ok_or("无 Answer 段(NODATA, 钥匙铺没发记录)")?;
    for a in answers {
        if a.get("type").and_then(|t| t.as_i64()) != Some(65) {
            continue;
        }
        let data = a
            .get("data")
            .and_then(|d| d.as_str())
            .ok_or("HTTPS 记录缺 data")?;
        if let Some(cfg) = ech_from_record(data)? {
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
#[path = "../tests/robot/keys.rs"]
mod tests;
