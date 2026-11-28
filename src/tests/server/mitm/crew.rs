//! 镜像机器人测试：URL 模板、请求剥头、响应校验、链上竞速与熔断边界。
use super::*;
use http::Method;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn mirror_chain_cap_scope() {
    // is_big_file_host 走路由表（数据），先装种子表。
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = std::env::temp_dir().join("gitport_mirror_cap_seed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::pool::serial_load(&dir, Vec::new(), None);

    for h in [
        "raw.githubusercontent.com",
        "camo.githubusercontent.com",
        "avatars.githubusercontent.com",
        "user-images.githubusercontent.com",
        "media.githubusercontent.com",
        "gist.githubusercontent.com",
        "codeload.github.com",
    ] {
        assert_eq!(mirror_chain_cap(h), Some(5), "{h} 应限长 5 家");
    }
    for h in [
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ] {
        assert_eq!(mirror_chain_cap(h), None, "{h} 应用全链");
    }
}

#[test]
fn mirror_request_strips_identity_and_hop_by_hop() {
    let out = hyper::Request::builder()
        .method(Method::GET)
        .uri("https://raw.githubusercontent.com/a/b")
        .header("cookie", "logged_in=yes")
        .header("authorization", "Bearer tok")
        .header("connection", "close")
        .header("keep-alive", "timeout=5")
        .header("upgrade", "websocket")
        .header("te", "trailers")
        .header("range", "bytes=0-1023")
        .header("accept-encoding", "gzip")
        .header("user-agent", "UA/1.0")
        .body(protocol::empty_body())
        .unwrap();
    let req = mirror_request(
        &out,
        "https://gh-proxy.com",
        "https://raw.githubusercontent.com/a/b",
    )
    .unwrap();
    let h = req.headers();
    for gone in [
        "cookie",
        "authorization",
        "host",
        "referer",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
    ] {
        assert!(h.get(gone).is_none(), "{gone} 应被剥除");
    }
    assert_eq!(h.get("range").unwrap(), "bytes=0-1023", "业务头必须保留");
    assert_eq!(h.get("accept-encoding").unwrap(), "gzip");
    assert_eq!(h.get("user-agent").unwrap(), MIRROR_UA);
    let uri = req.uri().to_string();
    assert!(
        uri.starts_with("https://gh-proxy.com/https://raw.githubusercontent.com/"),
        "拼 URL 形态: {uri}"
    );
}

/// 测试用直连腿：恒失败(不拨真网)，用于驱动候选循环与失败降权路径。
fn mirror_test_direct_leg() -> DirectLeg<'static> {
    Box::pin(async { Err::<hyper::Response<BoxBody>, String>("test: direct unavailable".into()) })
}

/// 纯直连耗尽不触发镜像链熔断。
#[tokio::test]
async fn direct_only_exhaustion_spares_chain_breaker() {
    let log: LogFn = Arc::new(|_: &str| {});
    let host = "cred-brk.test";
    crate::pool::MIRROR_BREAKER.clear(host);
    let req = hyper::Request::builder()
        .uri("https://cred-brk.test/f")
        .body(protocol::empty_body())
        .unwrap();
    let err = chain_fetch(
        &log,
        &req,
        host,
        mirror_test_direct_leg(),
    )
    .await
    .unwrap_err();
    assert!(err.contains("镜像链全灭"), "零镜像耗尽应报链全灭: {err}");
    assert!(
        !crate::pool::MIRROR_BREAKER.open(host),
        "直连独走耗尽不得触发镜像链熔断"
    );
}

/// 熔断只拦有镜像候选的请求，零镜像直连独走不撞熔断。
#[tokio::test]
async fn breaker_spares_direct_only_requests() {
    let log: LogFn = Arc::new(|_: &str| {});
    let host = "brk-cred.test";
    crate::pool::MIRROR_BREAKER.clear(host);
    crate::pool::MIRROR_BREAKER.set(host);
    let req = hyper::Request::builder()
        .uri("https://brk-cred.test/f?sig=abc")
        .body(protocol::empty_body())
        .unwrap();
    let err = chain_fetch(
        &log,
        &req,
        host,
        mirror_test_direct_leg(),
    )
    .await
    .unwrap_err();
    assert!(!err.contains("熔断"), "直连独走不得撞镜像熔断: {err}");
    assert!(err.contains("镜像链全灭"), "零镜像应报链全灭: {err}");
    crate::pool::MIRROR_BREAKER.clear(host);
}

/// 探片从直连腿起轮，不碰镜像。
#[tokio::test]
async fn probe_range_starts_at_direct_leg() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // 隔离：先清空注册表。
    crate::settings::save_worker_mirrors(Vec::new());
    let dir = std::env::temp_dir().join("gitport_probe_direct_seed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("routes.json"),
        r#"{
  "hosts": {"objects.githubusercontent.com": {"content": true, "big": true}},
  "mirrors_big": ["https://127.0.0.1:1"]
}"#,
    )
    .unwrap();
    crate::pool::serial_load(&dir, Vec::new(), None);
    crate::pool::MIRROR_BREAKER.clear("objects.githubusercontent.com");

    let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let log: LogFn = {
        let lines = lines.clone();
        Arc::new(move |s: &str| lines.lock().unwrap().push(s.to_string()))
    };
    let req = hyper::Request::builder()
        .method(Method::GET)
        .uri("https://objects.githubusercontent.com/big.bin")
        .header("range", "bytes=0-0")
        .body(protocol::empty_body())
        .unwrap();
    let resp = chain_fetch(
        &log,
        &req,
        "objects.githubusercontent.com",
        Box::pin(async {
            Ok::<_, String>(
                hyper::Response::builder()
                    .status(http::StatusCode::PARTIAL_CONTENT)
                    .header("content-range", "bytes 0-0/12345678")
                    .body(protocol::empty_body())
                    .unwrap(),
            )
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        resp.extensions().get::<&'static str>().copied(),
        Some("direct"),
        "探片响应应来自直连腿"
    );
    let got = lines.lock().unwrap().join("\n");
    assert!(got.contains("探片直连"), "直连第一棒应有探片直连标签: {got}");
    assert!(
        !got.contains("127.0.0.1:1"),
        "镜像只兜底, 探片不应触碰镜像: {got}"
    );
    crate::settings::save_worker_mirrors(Vec::new());
}

/// 健康直连追加为末位；失败窗未过或已在窗内不追加。
#[test]
fn append_direct_gated_by_health_and_presence() {
    let mut order = vec![0usize, 1, 2, 3, 4];
    append_direct_if_missed(&mut order, 8, 0, 1_000);
    assert_eq!(order.last(), Some(&8), "健康直连(降权已过期)应追加为末位");
    let mut order = vec![0usize, 1, 2, 3, 4];
    // 降权到 46_000 才过期, 现在 1_500: 还在窗内, 别急着重拨。
    append_direct_if_missed(&mut order, 8, 46_000, 1_500);
    assert!(!order.contains(&8), "失败窗未过不追加, 别急着重拨");
    let mut order = vec![0usize, 4, 8];
    append_direct_if_missed(&mut order, 8, 0, 1_000);
    assert_eq!(order, vec![0, 4, 8], "已在窗内不重复追加");
}

/// 实网验尸：h2 拉 Range 段，体必须读满 content-length（回归"头正常体 0B EOF"）。
#[tokio::test]
#[ignore]
async fn mirror_h2_body_probe() {
    let mut tls = None;
    for attempt in 1..=3 {
        match crate::pool::dial::dial_tls_simple("gh-proxy.org").await {
            Ok(t) => {
                tls = Some(t);
                break;
            }
            Err(e) => eprintln!("探针拨号第 {attempt} 次未成: {e}"),
        }
    }
    let tls = tls.expect("3 次探针拨号全失败");
    assert_eq!(
        tls.ssl().selected_alpn_protocol(),
        Some(b"h2".as_slice()),
        "CF 系应协商出 h2"
    );
    drop(tls);
    let log: LogFn = Arc::new(|_| {});
    let client = crate::server::upstream::mirror_client(&log);
    let mut resp = None;
    for attempt in 1..=3 {
        let req = hyper::Request::builder()
            .uri("https://gh-proxy.org/https://raw.githubusercontent.com/torvalds/linux/master/README")
            .header("user-agent", MIRROR_UA)
            .header("range", "bytes=0-65535")
            .body(protocol::empty_body())
            .unwrap();
        match tokio::time::timeout(Duration::from_secs(15), client.request(req)).await {
            Ok(Ok(r)) => {
                resp = Some(r);
                break;
            }
            other => eprintln!("拨号/请求第 {attempt} 次未成: {other:?}"),
        }
    }
    let resp = resp.expect("3 次尝试全失败");
    // 靶子：体必须读满 content-length（回归"头正常体 0B EOF"）。
    let status = resp.status().as_u16();
    assert!(
        status == 206 || status == 200,
        "镜像应回 206/200, 拿到 {status}"
    );
    let cl: usize = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or_default();
    let body = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert!(
        !body.is_empty(),
        "h2 体必须非空——旧坑'头正常体 0B EOF'回归即在此挂"
    );
    if cl > 0 {
        assert_eq!(
            body.len(),
            cl,
            "h2 体必须读满 content-length({cl})——旧坑'头正常体 0B EOF'回归即在此挂"
        );
    }
    eprintln!(
        "[探针] h2 体验证通过: status={status} cl={cl} body={}B 前16字节={:02x?}",
        body.len(),
        &body[..16.min(body.len())]
    );
}

#[test]
fn rotate_walk_respects_limit() {
    assert_eq!(walk_order(8, 0, 5), vec![0, 1, 2, 3, 4]);
    assert_eq!(walk_order(8, 6, 5), vec![6, 7, 0, 1, 2]);
    assert_eq!(walk_order(3, 0, 8), vec![0, 1, 2], "limit 大于链长：全链");
    assert_eq!(walk_order(1, 0, 5), vec![0], "单镜像：不切分，行为同旧");
}

/// {url_enc} 转义口径：字母数字与 . - _ ~ 保留，其余（含中文与 ://）逐字节 %XX。
#[test]
fn fill_template_url_enc_keeps_unreserved_only() {
    let url = "https://raw.githubusercontent.com/a/b/main/文件 name.png?q=1";
    let out = fill_template("{mirror}/{url_enc}".to_string(), "https://m.example", url);
    assert_eq!(
        out,
        "https://m.example/https%3A%2F%2Fraw.githubusercontent.com%2Fa%2Fb%2Fmain%2F%E6%96%87%E4%BB%B6%20name.png%3Fq%3D1"
    );
    // 带 query 的 {url} 也必须编码：原样拼会让镜像把 ?q=1 当成自己的 query，
    // release-assets 的签名参数就是这样丢的。
    let plain = fill_template("{mirror}/{url}".to_string(), "https://m.example", url);
    assert_eq!(
        plain,
        "https://m.example/https%3A%2F%2Fraw.githubusercontent.com%2Fa%2Fb%2Fmain%2F%E6%96%87%E4%BB%B6%20name.png%3Fq%3D1"
    );
    // 无 query 的普通 release 路径保持原样，不影响已验证成功的链路。
    assert_eq!(
        fill_template(
            "{mirror}/{url}".to_string(),
            "https://m.example",
            "https://github.com/o/r/releases/download/v1/a.zip"
        ),
        "https://m.example/https://github.com/o/r/releases/download/v1/a.zip"
    );
    assert_eq!(url_for_suffix("https://x/a.png"), "https://x/a.png");
    assert_eq!(
        url_for_suffix("https://x/a?q=1&sig=2"),
        "https%3A%2F%2Fx%2Fa%3Fq%3D1%26sig%3D2"
    );
}

#[test]
fn mirror_response_validation() {
    assert!(validate_mirror_response(true, 206, "application/octet-stream", false).is_ok());
    assert!(validate_mirror_response(true, 304, "text/html", false).is_ok());
    assert!(validate_mirror_response(false, 304, "", false).is_ok());
    assert!(validate_mirror_response(false, 200, "application/octet-stream", false).is_ok());
    assert!(
        validate_mirror_response(true, 200, "application/octet-stream", false).is_err(),
        "带 Range 回 200：镜像不认 Range, 必须换家"
    );
    // 探测轮例外：200 全量放行，body 由调用方当单流接管；HTML 仍然拦。
    assert!(validate_mirror_response(true, 200, "application/zip", true).is_ok());
    assert!(validate_mirror_response(true, 200, "text/html", true).is_err());
    assert!(validate_mirror_response(true, 206, "application/zip", true).is_ok());
    assert!(validate_mirror_response(true, 403, "text/html", false).is_err());
    assert!(validate_mirror_response(false, 302, "text/html", false).is_err());
    assert!(validate_mirror_response(false, 200, "text/html; charset=utf-8", false).is_err());
}

/// 整包 GET 收到 206 按失败处理，不当完整文件交付。
#[test]
fn stream_start_rejects_206_without_range() {
    let resp = |status: u16, cr: &str| {
        hyper::Response::builder()
            .status(status)
            .header("content-range", cr)
            .body(protocol::empty_body())
            .unwrap()
    };
    assert_eq!(
        stream_start_mismatch(None, &resp(206, "bytes 0-99/1000")),
        Some("未请求 Range 却回 206".to_string()),
        "没要 Range 却回 206 必须判失败"
    );
    assert_eq!(stream_start_mismatch(None, &resp(200, "")), None, "200 全量照旧放行");
    assert_eq!(
        stream_start_mismatch(Some("bytes=0-99"), &resp(206, "bytes 0-99/1000")),
        None,
        "带 Range 且起点对齐照旧放行"
    );
}
