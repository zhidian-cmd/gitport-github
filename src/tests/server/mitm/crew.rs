//! 镜像机器人测试：URL 模板、请求剥头、响应校验、链上竞速与熔断边界。
use super::*;
use http::Method;
use std::sync::Arc;
use std::time::Duration;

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
    assert!(validate_mirror_response(true, 206, "application/octet-stream").is_ok());
    assert!(validate_mirror_response(true, 304, "text/html").is_ok());
    assert!(validate_mirror_response(false, 304, "").is_ok());
    assert!(validate_mirror_response(false, 200, "application/octet-stream").is_ok());
    assert!(
        validate_mirror_response(true, 200, "application/octet-stream").is_err(),
        "带 Range 回 200：镜像不认 Range, 必须换家"
    );
    assert!(validate_mirror_response(true, 403, "text/html").is_err());
    assert!(validate_mirror_response(false, 302, "text/html").is_err());
    assert!(validate_mirror_response(false, 200, "text/html; charset=utf-8").is_err());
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

/// 链归属：release 下载路径归 release-assets，其余（archive/codeload/裸域）不归属。
#[test]
fn mirror_chain_host_dedicated() {
    assert_eq!(
        mirror_chain_host("github.com", "/o/r/releases/download/v1/f.exe"),
        "release-assets.githubusercontent.com"
    );
    assert_eq!(
        mirror_chain_host("github.com", "/o/r/archive/refs/tags/v1.tar.gz"),
        "github.com",
        "archive 迁池"
    );
    assert_eq!(
        mirror_chain_host("objects.githubusercontent.com", "/x"),
        "objects.githubusercontent.com"
    );
    assert_eq!(mirror_chain_host("github.com", "/o/r"), "github.com");
}

/// 熔断按 host 记账：置位/清除/不串域。
#[test]
fn mirror_breaker_open_set_clear_by_host() {
    let camo = "camo.githubusercontent.com";
    let media = "media.githubusercontent.com";
    let b = &crate::server::mitm::download::MIRROR_BREAKER;
    assert!(!b.open(camo));
    b.set(camo);
    assert!(b.open(camo));
    assert!(!b.open(media), "熔断按 host 记账，不得串到其他归属域");
    b.clear(camo);
    assert!(!b.open(camo));
}

/// 开关语义：mirror_chain 只筛显示开启且未标红的镜像，所有归属域同一规则；
/// 域不在归属列表（如 raw 普通流量）一律空链。
#[test]
fn mirror_chain_filters_enabled_and_gates_hosts() {
    // 注册表是进程级全局态：持池锁防并行测试互刷。
    let _g = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    crate::settings::save_worker_mirrors(vec![
        crate::settings::WorkerMirror {
            url: "https://on.example".into(),
            on: true,
            template: String::new(),
            invalid: false,
        },
        crate::settings::WorkerMirror {
            url: "https://off.example".into(),
            on: false,
            template: String::new(),
            invalid: false,
        },
        crate::settings::WorkerMirror {
            url: "https://bad.example".into(),
            on: true,
            template: String::new(),
            invalid: true,
        },
    ]);
    for h in [
        "release-assets.githubusercontent.com",
        "media.githubusercontent.com",
        "camo.githubusercontent.com",
        "objects.githubusercontent.com",
    ] {
        assert_eq!(
            mirror_chain(h),
            vec!["https://on.example".to_string()],
            "{h} 链只留开启且未标红的镜像: {:?}",
            mirror_chain(h)
        );
    }
    assert!(
        mirror_chain("raw.githubusercontent.com").is_empty(),
        "raw 普通流量无镜像概念, 不在归属列表"
    );
    crate::settings::save_worker_mirrors(Vec::new());
}
