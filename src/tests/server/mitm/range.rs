//! Range 尺子单测：区间解析 / Content-Range 解析 / 续传起点 / 对齐校验。
use crate::server::mitm::download::range::{
    content_range_mismatch, continuation_range, parse_content_range, parse_range,
};

/// Range 请求头解析：闭区间/开区间收，后缀与多段范围拒收。
#[test]
fn request_range_parse() {
    assert_eq!(parse_range("bytes=0-99"), Some((0, Some(99))));
    assert_eq!(parse_range("bytes=100-"), Some((100, None)));
    assert_eq!(parse_range("bytes=0-"), Some((0, None)));
    assert_eq!(parse_range("bytes=-500"), None, "后缀范围不认识");
    assert_eq!(parse_range("bytes=0-9,20-29"), None, "多段范围不认识");
    assert_eq!(parse_range("items=0-9"), None);
}

/// Content-Range 解析：常规/星号总长/未知终点。
#[test]
fn content_range_parse() {
    assert_eq!(
        parse_content_range("bytes 100-999/8000"),
        Some((Some(100), Some(999), Some(8000)))
    );
    assert_eq!(
        parse_content_range("bytes 0-9/*"),
        Some((Some(0), Some(9), None))
    );
    assert_eq!(
        parse_content_range("bytes */8000"),
        Some((None, None, Some(8000)))
    );
    assert_eq!(parse_content_range("nope"), None);
}

/// 续传 Range 值：绝对起点 = 原起点 + 已交付；终点沿用原区间（无则开区间）。
#[test]
fn continuation_range_math() {
    assert_eq!(
        continuation_range(1000, 500, Some(9999)).unwrap(),
        "bytes=1500-9999"
    );
    assert_eq!(continuation_range(0, 65536, None).unwrap(), "bytes=65536-");
    assert_eq!(continuation_range(0, 0, Some(9)).unwrap(), "bytes=0-9");
    assert!(continuation_range(0, 100, Some(99)).is_err(), "已交付越界必须拒绝");
}

/// 续传响应对齐校验：起点错/终点错/总长错各拦一处，全对放行。
#[test]
fn content_range_alignment() {
    let mut hm = http::HeaderMap::new();
    hm.insert(
        "content-range",
        http::HeaderValue::from_static("bytes 1500-9999/10000"),
    );
    assert!(content_range_mismatch(&hm, 1500, Some(9999), Some(10000)).is_none());
    assert!(content_range_mismatch(&hm, 1600, Some(9999), Some(10000)).is_some(), "起点不符必须拦");
    assert!(
        content_range_mismatch(&hm, 1500, Some(8888), Some(10000)).is_some(),
        "终点不符必须拦"
    );
    assert!(
        content_range_mismatch(&hm, 1500, Some(9999), Some(9999)).is_some(),
        "总长不符必须拦"
    );
    // 无 Content-Range：不在此拦（起点对齐由对齐校验兜住）。
    let empty = http::HeaderMap::new();
    assert!(content_range_mismatch(&empty, 1500, None, None).is_none());
}

/// 初片探大小：Content-Range 抄出总大小，现取现用不进备忘。
#[test]
fn total_parsed_from_content_range() {
    let total = parse_content_range("bytes 0-262143/1048576").and_then(|(_, _, t)| t);
    assert_eq!(total, Some(1048576), "总大小从响应头现取");
    // 后缀区间也认（bytes */T）。
    let total2 = parse_content_range("bytes */2048").and_then(|(_, _, t)| t);
    assert_eq!(total2, Some(2048));
    // 畸形给 None，不 panic。
    assert!(parse_content_range("nonsense").is_none());
}
