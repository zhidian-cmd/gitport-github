//! Range 尺子单测：区间解析 / Content-Range 解析。
use crate::server::mitm::download::range::{parse_content_range, parse_range};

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
