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

/// 续传 Range 值：绝对起点 = 原起点 + 已交付；终点沿用原区间（无则开区间）。
pub(crate) fn continuation_range(
    range_start: u64,
    delivered: u64,
    range_end: Option<u64>,
) -> Result<String, String> {
    let start = range_start + delivered;
    match range_end {
        Some(e) if e >= start => Ok(format!("bytes={start}-{e}")),
        Some(_) => Err("续传起点越界".into()),
        None => Ok(format!("bytes={start}-")),
    }
}

/// 续传响应对齐校验：起点必须等于续传请求起点；终点/总长有据可查时必须一致。
/// 无 Content-Range 时不在此拦（起点对齐已由刀口校验兜住）。
pub(crate) fn content_range_mismatch(
    headers: &http::HeaderMap,
    want_start: u64,
    want_end: Option<u64>,
    want_total: Option<u64>,
) -> Option<String> {
    let Some(cr) = headers.get("content-range").and_then(|v| v.to_str().ok()) else {
        return None;
    };
    let Some((s, e, t)) = parse_content_range(cr) else {
        return Some(format!("Content-Range 无法解析: {cr}"));
    };
    if s != Some(want_start) {
        return Some(format!("Content-Range 起点 {s:?} != 续传起点 {want_start}"));
    }
    if let (Some(we), Some(re)) = (want_end, e) {
        if we != re {
            return Some(format!("Content-Range 终点 {re} != 原区间终点 {we}"));
        }
    }
    if let (Some(wt), Some(rt)) = (want_total, t) {
        if wt != rt {
            return Some(format!("Content-Range 总长 {rt} != 原对象总长 {wt}"));
        }
    }
    None
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/range.rs"]
mod tests;
