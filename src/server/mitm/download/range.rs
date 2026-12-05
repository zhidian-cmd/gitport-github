//! Range 尺子：区间解析、续传起点、Content-Range 对齐校验的唯一实现。
//! 纯计算不联网、无状态；总机、下载门、调度台全用这一把，别处不许再写第二份。

/// "bytes=A-B" / "bytes=A-" → (A, Some(B)/None)；后缀或多段范围返回 None。
/// 容忍 "bytes = A-B" 的空格写法。
pub(crate) fn parse_range(v: &str) -> Option<(u64, Option<u64>)> {
    let rest = v.trim().strip_prefix("bytes")?.trim_start().strip_prefix('=')?.trim();
    if rest.contains(',') {
        return None;
    }
    let (a, b) = rest.split_once('-')?;
    let a = a.trim().parse::<u64>().ok()?;
    let bt = b.trim();
    let b = if bt.is_empty() {
        None
    } else {
        Some(bt.parse::<u64>().ok()?)
    };
    Some((a, b))
}

/// Content-Range "bytes S-E/T"（或 "bytes */T"；`=` 与空格分隔都认）解析。
pub(crate) fn parse_content_range(v: &str) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    let rest = v
        .trim()
        .strip_prefix("bytes")?
        .trim_start()
        .trim_start_matches('=')
        .trim();
    let (range, total) = rest.split_once('/')?;
    let total = total.trim().parse::<u64>().ok();
    if range.trim() == "*" {
        return Some((None, None, total));
    }
    let (s, e) = range.trim().split_once('-')?;
    Some((
        s.trim().parse::<u64>().ok(),
        e.trim().parse::<u64>().ok(),
        total,
    ))
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/range.rs"]
mod tests;
