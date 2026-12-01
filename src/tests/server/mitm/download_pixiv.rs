//! pixiv 直通门判定与请求构造纯逻辑测试（不碰网络）。
use super::*;

#[test]
fn admits_only_bare_domain() {
    assert!(admissible("pixiv.net"));
    assert!(admissible("PIXIV.NET"));
    // 子域与别家不归本门：www 走现有 h2 路径，图片域另有安排。
    assert!(!admissible("www.pixiv.net"));
    assert!(!admissible("i.pximg.net"));
    assert!(!admissible("accounts.pixiv.net"));
    assert!(!admissible("github.com"));
}

/// 造一个模拟浏览器出站的 GET 请求。
fn fake_out(path: &str, headers: &[(&str, &str)]) -> hyper::Request<BoxBody> {
    let mut b = hyper::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://pixiv.net{path}"));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(crate::server::protocol::empty_body()).unwrap()
}

#[test]
fn passthrough_keeps_identity_strips_hops() {
    let out = fake_out(
        "/en/?a=1&b=%E4%B8%AD",
        &[
            ("cookie", "p_ab_id=1; PHPSESSID=abc"),
            ("user-agent", "Mozilla/5.0 TestUA"),
            ("referer", "https://www.pixiv.net/"),
            ("x-custom", "keep-me"),
            // hop-by-hop 一组：全剥
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "close"),
            ("te", "trailers"),
            // 旧 Host 头也剥（显式重注）
            ("host", "pixiv.net"),
        ],
    );
    let req = passthrough(&out, "pixiv.net").unwrap();
    // 绝对 URI + 显式 Host（h1 裸 SendRequest 不自动生成 Host）。
    assert_eq!(req.uri(), "https://pixiv.net/en/?a=1&b=%E4%B8%AD");
    assert_eq!(req.headers().get("host").unwrap(), "pixiv.net");
    // 身份头原样保留：登录态不丢。
    assert_eq!(req.headers().get("cookie").unwrap(), "p_ab_id=1; PHPSESSID=abc");
    assert_eq!(req.headers().get("user-agent").unwrap(), "Mozilla/5.0 TestUA");
    assert_eq!(req.headers().get("referer").unwrap(), "https://www.pixiv.net/");
    assert_eq!(req.headers().get("x-custom").unwrap(), "keep-me");
    // hop-by-hop 全剥干净。
    for h in ["connection", "keep-alive", "proxy-connection", "te"] {
        assert!(req.headers().get(h).is_none(), "{h} 应被剥掉");
    }
}

#[test]
fn passthrough_bare_path_no_query() {
    let out = fake_out("/", &[]);
    let req = passthrough(&out, "pixiv.net").unwrap();
    assert_eq!(req.uri(), "https://pixiv.net/");
    assert_eq!(req.headers().get("host").unwrap(), "pixiv.net");
    assert_eq!(req.method(), http::Method::GET);
}

#[test]
fn passthrough_bare_query_no_path_seg() {
    // path_and_query 只有 query 的畸形形态（不至于出现，但不得 panic）。
    let out = hyper::Request::builder()
        .method(http::Method::GET)
        .uri("https://pixiv.net?q=1")
        .body(crate::server::protocol::empty_body())
        .unwrap();
    let req = passthrough(&out, "pixiv.net").unwrap();
    assert_eq!(req.uri(), "https://pixiv.net?q=1");
}
