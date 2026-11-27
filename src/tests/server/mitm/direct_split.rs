//! 段请求模板不变量：URL 与凭据头原样保留、Range 精确替换、逐跳头剥离。
use super::{skip_request_header, skip_response_header, Tpl};
use crate::server::mitm::download::merge::{
    content_range_end, content_range_start, content_range_total,
};
use http::{HeaderMap, HeaderValue, Method};

fn tpl() -> Tpl {
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("bench/1.0"));
    headers.insert(
        "host",
        HeaderValue::from_static("media.githubusercontent.com"),
    );
    headers.insert("cookie", HeaderValue::from_static("user_session=SECRET"));
    headers.insert("authorization", HeaderValue::from_static("Bearer SECRET"));
    headers.insert(
        "proxy-authorization",
        HeaderValue::from_static("Basic SECRET"),
    );
    headers.insert("if-none-match", HeaderValue::from_static("\"etag\""));
    headers.insert("if-range", HeaderValue::from_static("\"etag\""));
    headers.insert("accept-encoding", HeaderValue::from_static("gzip"));
    headers.insert("connection", HeaderValue::from_static("keep-alive"));
    headers.insert("range", HeaderValue::from_static("bytes=9-9"));
    Tpl {
        method: Method::GET,
        uri: "/o/r/main/assets/big.png".parse().unwrap(),
        headers,
    }
}

#[test]
fn segment_request_keeps_credentials_and_sets_exact_range() {
    let req = tpl().build(262_144, 524_288).expect("构造段请求");
    assert_eq!(req.method(), Method::GET);
    assert_eq!(
        req.headers().get("range").unwrap(),
        "bytes=262144-524287",
        "Range 是半开区间 [s,e) → s-(e-1)"
    );
    // URL 与凭据头原样保留。
    assert_eq!(req.headers().get("cookie").unwrap(), "user_session=SECRET");
    assert_eq!(req.headers().get("authorization").unwrap(), "Bearer SECRET");
    assert_eq!(
        req.headers().get("proxy-authorization").unwrap(),
        "Basic SECRET"
    );
    // if-none-match/if-range/connection 剥掉；accept-encoding 透传。
    for k in ["if-none-match", "if-range", "connection"] {
        assert!(req.headers().get(k).is_none(), "{k} 不该被复制进段请求");
    }
    assert_eq!(req.headers().get("user-agent").unwrap(), "bench/1.0");
    assert_eq!(
        req.headers().get("accept-encoding").unwrap(),
        "gzip",
        "压缩协商必须透传——切片按压缩流字节切"
    );
    assert_eq!(
        req.headers().get("host").unwrap(),
        "media.githubusercontent.com"
    );
}

#[test]
fn signed_query_survives_segment_template() {
    // 带签名 query 的 URL 进段模板后一个字都不能丢，凭据头同样保留。
    let mut t = tpl();
    t.uri =
        "/o/r/main/assets/big.png?jwt=eyJhbGciOiJIUzI1NiJ9&sig=deadbeef&X-Amz-Credential=AKIA"
            .parse()
            .unwrap();
    let req = t.build(0, 1).expect("构造段请求");
    assert_eq!(
        req.uri().path_and_query().unwrap().as_str(),
        "/o/r/main/assets/big.png?jwt=eyJhbGciOiJIUzI1NiJ9&sig=deadbeef&X-Amz-Credential=AKIA"
    );
    assert_eq!(req.headers().get("cookie").unwrap(), "user_session=SECRET");
    assert_eq!(req.headers().get("range").unwrap(), "bytes=0-0");
}

#[test]
fn original_range_header_is_replaced_not_stacked() {
    let req = tpl().build(0, 1).unwrap();
    let ranges: Vec<_> = req.headers().get_all("range").iter().collect();
    assert_eq!(ranges.len(), 1, "原始 Range 必须被替换，不能叠成多区间");
    assert_eq!(ranges[0], "bytes=0-0");
}

#[test]
fn range_helpers_parse_206_headers() {
    assert_eq!(
        content_range_total(Some("bytes 0-0/1608296")),
        Some(1_608_296)
    );
    assert_eq!(content_range_total(Some("bytes 0-0/*")), None);
    assert_eq!(content_range_total(None), None);
    assert_eq!(
        content_range_start(Some("bytes 262144-524287/1608296")),
        Some(262_144)
    );
    assert_eq!(content_range_start(Some("bytes 0-0/*")), Some(0));
    assert_eq!(
        content_range_end(Some("bytes 262144-524287/1608296")),
        Some(524_287)
    );
    assert_eq!(content_range_end(Some("bytes=0-0/*")), Some(0));
    assert_eq!(content_range_end(None), None);
}

#[test]
fn hop_by_hop_and_range_headers_are_not_carried_to_client() {
    for k in ["content-range", "content-length", "transfer-encoding", "connection"] {
        assert!(skip_response_header(k), "{k} 必须剥掉");
    }
    // content-encoding 透传。
    assert!(!skip_response_header("content-encoding"));
    assert!(!skip_response_header("content-type"), "图片 content-type 必须保留");
    assert!(!skip_response_header("etag"));
    assert!(!skip_request_header("cookie"));
    assert!(!skip_request_header("authorization"));
    assert!(!skip_request_header("proxy-authorization"));
    assert!(skip_request_header("if-none-match"));
    assert!(skip_request_header("if-range"));
    assert!(!skip_request_header("user-agent"));
}
