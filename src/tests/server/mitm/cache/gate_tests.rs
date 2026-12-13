//! 缓存门准入钉子：GET、不带 Range、不带 no-cache 三条件，强刷绕过、max-age=0 不绕过。

use super::gate_open;

fn hdrs(cache_control: Option<&str>) -> http::HeaderMap {
    let mut h = http::HeaderMap::new();
    if let Some(c) = cache_control {
        h.insert(
            "cache-control",
            http::HeaderValue::from_str(c).unwrap(),
        );
    }
    h
}

#[test]
fn gate_open_rules() {
    use http::Method;
    // GET 无附加头：放行。
    assert!(gate_open(&Method::GET, &hdrs(None)));
    // no-cache：强刷必须绕过。
    assert!(!gate_open(&Method::GET, &hdrs(Some("no-cache"))));
    assert!(!gate_open(&Method::GET, &hdrs(Some("max-age=0, no-cache"))));
    // max-age=0 不是强制刷新，放行。
    assert!(gate_open(&Method::GET, &hdrs(Some("max-age=0"))));
    // no-store 是响应侧指令，不挡请求。
    assert!(gate_open(&Method::GET, &hdrs(Some("no-store"))));
    // Range 请求不进缓存门。
    let mut r = hdrs(None);
    r.insert("range", http::HeaderValue::from_static("bytes=0-1"));
    assert!(!gate_open(&Method::GET, &r));
    // 非 GET 不进。
    assert!(!gate_open(&Method::POST, &hdrs(None)));
    assert!(!gate_open(&Method::HEAD, &hdrs(None)));
}
