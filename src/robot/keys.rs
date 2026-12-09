//! DoH 取公共钥匙：问钥匙铺域名的 HTTPS(type65) 记录解析出 ech 公钥，按名缓存半小时；
//! 传输走 hands::doh_json_query（同款 DoH JSON 客户端），阿里主查、DNSPod 备查。

use boring::base64::decode_block;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::hands;

const CACHE_TTL: Duration = Duration::from_secs(30 * 60);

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

/// 直连一家 DoH（type 65 HTTPS 记录）：传输走 hands::doh_json_query，这里只管解析。
async fn doh_get(ip: &str, sni: &str, path: &str, name: &str) -> std::io::Result<Vec<u8>> {
    let body = hands::doh_json_query(ip, sni, path, name, 65)
        .await
        .map_err(std::io::Error::other)?;
    ech_from_json(&body).map_err(|e| std::io::Error::other(format!("DoH 解析失败: {e}")))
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
