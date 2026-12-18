//! gh_defuse：GitHub 风控拦截页(403 restricted / 400 Whoa)本地嗅探与 IP 轮换化解。
use super::switchboard::get_direct;
use super::{PeekRaw, UpstreamInfo};
use crate::pool;
use crate::server::upstream::BoxBody;
use crate::util::{lock, LogFn};
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 换尽 IP 仍风控的限频：同 host 30s 只留首条。
static LAST_GIVEUP: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

fn giveup_logged_recently(host: &str) -> bool {
    let map = LAST_GIVEUP.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = lock(map);
    let now = Instant::now();
    g.retain(|_, t| now - *t < Duration::from_secs(30));
    g.insert(host.to_string(), now).is_some()
}

/// 边收边解压判前 4KB（br/gzip），原始压缩帧留作 PeekRaw。
async fn is_gh_block_page(resp: &mut hyper::Response<BoxBody>) -> bool {
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if !ct.contains("text/html") {
        return false;
    }
    let enc = resp
        .headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !enc.is_empty()
        && !matches!(enc.as_str(), "identity" | "gzip" | "br" | "zstd" | "deflate")
    {
        return false;
    }
    let compressed = !enc.is_empty() && enc != "identity";
    let mut raw: Vec<Bytes> = Vec::new();
    let mut comp: Vec<u8> = Vec::new();
    let mut plain: Vec<u8> = Vec::new();
    let body = resp.body_mut();
    while plain.len() < 4096 && raw.len() < 8 {
        match http_body_util::BodyExt::frame(body).await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if compressed {
                        comp.extend_from_slice(&data);
                        plain = decompress_partial(&comp, &enc, 8192);
                    } else {
                        plain.extend_from_slice(&data);
                    }
                    raw.push(data);
                    if compressed && comp.len() > 128 * 1024 {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    if raw.is_empty() {
        return false;
    }
    resp.extensions_mut().insert(PeekRaw(raw));
    if plain.is_empty() {
        return false;
    }
    let chunk = String::from_utf8_lossy(&plain[..plain.len().min(4096)]).to_lowercase();
    // 400 只认 GitHub 风控文案（"has been restricted"/"whoa there"）；通用 400 不换 IP。
    chunk.contains("has been restricted") || chunk.contains("whoa there")
}

/// 风控重试上限 24 ≈ 路由候选全试一遍；后续请求共享边冷却不重扫。
const DEFUSE_MAX_TRIES: usize = 24;

/// 解风控单步：归属缺失最多重试 3 次，正常分支试满 DEFUSE_MAX_TRIES。
fn defuse_retry(ip_empty: bool, empty_retries: u8, tried: usize) -> bool {
    if ip_empty {
        return empty_retries <= 3;
    }
    tried < DEFUSE_MAX_TRIES
}

/// 解压缩前 max 字节：gzip→GzDecoder，br→BrotliDecoder，zstd→ruzstd 流式解码，
/// deflate→先按 zlib 包裹解、解不动退裸 deflate；其余原样截取。
pub(super) fn decompress_partial(data: &[u8], enc: &str, max: usize) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    match enc {
        "gzip" => {
            let _ = flate2::read::GzDecoder::new(data)
                .take(max as u64)
                .read_to_end(&mut out);
        }
        "br" => {
            let dec = brotli_decompressor::Decompressor::new(data, 4096);
            let _ = dec.take(max as u64).read_to_end(&mut out);
        }
        "zstd" => {
            let dec = match ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(data)) {
                Ok(d) => d,
                Err(_) => return out,
            };
            let _ = dec.take(max as u64).read_to_end(&mut out);
        }
        "deflate" => {
            // HTTP deflate 规范是 zlib 包裹；个别服务器裸 deflate，zlib 解不动再试裸。
            let _ = flate2::read::ZlibDecoder::new(data)
                .take(max as u64)
                .read_to_end(&mut out);
            if out.is_empty() {
                let _ = flate2::read::DeflateDecoder::new(data)
                    .take(max as u64)
                    .read_to_end(&mut out);
            }
        }
        _ => out.extend_from_slice(&data[..data.len().min(max)]),
    }
    out
}

pub(super) async fn gh_defuse(
    log: &LogFn,
    host: &str,
    info: &UpstreamInfo,
    out: &hyper::Request<BoxBody>,
    body: &Option<Bytes>,
) -> Result<hyper::Response<BoxBody>, String> {
    let mut resp = get_direct(log, out, host, info, body).await?;
    let mut tried = 0; // 已重试候选数（仅日志）
    let mut seen: Vec<String> = Vec::new(); // 本轮已试 IP（仅日志链）
    let mut empty_ip_retries = 0u8; // 归属缺失分支重试计数
    loop {
        if !is_gh_block_page(&mut resp).await {
            return Ok(resp);
        }
        let (ip, id) = info.lock().unwrap().clone();
        if !crate::robot::route::is_managed(host) {
            return Ok(resp); // 非受管域名：无表可换，透传
        }
        if ip.is_empty() {
            empty_ip_retries += 1;
            if !defuse_retry(true, empty_ip_retries, tried) {
                return Ok(resp);
            }
            resp = match get_direct(log, out, host, info, body).await {
                Ok(r) => r,
                Err(e) => return Err(e),
            };
            continue;
        }
        pool::note_failure(host, &ip, Some(id)).await; // 三清：摘命中风控页的通道 + 清游标 + 延迟沉底
        tried += 1;
        seen.push(ip.to_string());
        if !defuse_retry(false, empty_ip_retries, tried) {
            // 这是 GitHub 对本机出口 IP 的人机验证，不是本程序故障。
            if !giveup_logged_recently(host) {
                (log)(&format!(
                    "[MITM] {host} 连换 {tried} 个 IP({}) 都是 GitHub 风控页, 原样返回该请求(后台请求页面未必看得见)",
                    seen.join("→")
                ));
            }
            return Ok(resp);
        }
        // 静默重试（物理换 IP 有拨号日志）。
        resp = match get_direct(log, out, host, info, body).await {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
    }
}

#[cfg(test)]
#[path = "../../tests/server/mitm/defuse.rs"]
mod tests;
