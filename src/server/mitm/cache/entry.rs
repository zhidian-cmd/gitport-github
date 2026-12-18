//! 磁盘条目编解码：`[4B 头长][json 头元数据][体]`，缓存层专用；断电安全与容量治理在调用方。

use bytes::Bytes;
use hyper::header::{HeaderName, HeaderValue};

/// 解码后的条目：规范化响应头 + 体（只收 200——写入侧恒 200，状态码不落盘）。
pub(in crate::server::mitm) struct DiskEntry {
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
}

/// 编码单条目；headers 与盘上 json 数组一一对应。
pub(in crate::server::mitm) fn encode(key: &str, headers: &[Vec<String>], body: &[u8]) -> Vec<u8> {
    let header = serde_json::json!({
        "key": key,
        "headers": headers,
    });
    let hbytes = serde_json::to_vec(&header).expect("JSON 序列化不会失败");
    let mut buf = Vec::with_capacity(4 + hbytes.len() + body.len());
    buf.extend_from_slice(&(hbytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(&hbytes);
    buf.extend_from_slice(body);
    buf
}

/// 解码单条目：校验长度/截断/元数据/键。
pub(in crate::server::mitm) fn decode(
    raw: &[u8],
    want_key: &str,
) -> Result<DiskEntry, &'static str> {
    if raw.len() < 4 {
        return Err("文件过短");
    }
    let hlen = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let end = 4usize.checked_add(hlen).ok_or("头部长度溢出")?;
    if raw.len() < end {
        return Err("条目截断"); // miss 自愈
    }
    let header: serde_json::Value = serde_json::from_slice(&raw[4..end]).map_err(|_| "元数据损坏")?;
    if header.get("key").and_then(|k| k.as_str()) != Some(want_key) {
        return Err("哈希碰撞"); // 不服务错页
    }
    let Some(arr) = header.get("headers").and_then(|v| v.as_array()) else {
        return Err("头部字段损坏");
    };
    let mut headers = Vec::with_capacity(arr.len());
    for pair in arr {
        let (Some(k), Some(v)) = (
            pair.get(0).and_then(|x| x.as_str()),
            pair.get(1).and_then(|x| x.as_str()),
        ) else {
            continue;
        };
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            headers.push((name, val));
        }
    }
    Ok(DiskEntry {
        headers,
        body: Bytes::copy_from_slice(&raw[end..]),
    })
}

/// 只读文件头的 key(url)：索引重建用；坏文件返回 None。
pub(in crate::server::mitm) fn key_of_file(path: &std::path::Path) -> Option<String> {
    let raw = std::fs::read(path).ok()?;
    if raw.len() < 4 {
        return None;
    }
    let hlen = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let end = 4usize.checked_add(hlen)?;
    if raw.len() < end {
        return None;
    }
    let header: serde_json::Value = serde_json::from_slice(&raw[4..end]).ok()?;
    header.get("key")?.as_str().map(str::to_string)
}
