//! 机器人收容层测试：请求剥头与 h2 实网探针（URL 模板/链归属/DNS 锁定已随⑥迁镜像手册测试）。
use crate::server::mitm::download::{mirror, wire};
use crate::server::protocol;
use crate::server::upstream::BROWSER_UA as MIRROR_UA;
use crate::util::LogFn;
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
    let req = wire::request_for_url(
        &out,
        &mirror::mirror_url("https://gh-proxy.com", "https://raw.githubusercontent.com/a/b"),
    )
    .unwrap();
    let h = req.headers();
    for gone in [
        "cookie",
        "authorization",
        "referer",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
    ] {
        assert!(h.get(gone).is_none(), "{gone} 应被剥除");
    }
    // 旧 host（raw.githubusercontent.com）必须被剥——现在注入的是目标镜像 host。
    assert_ne!(h.get("host").unwrap(), "raw.githubusercontent.com");
    assert_eq!(h.get("range").unwrap(), "bytes=0-1023", "业务头必须保留");
    assert_eq!(h.get("accept-encoding").unwrap(), "gzip");
    assert_eq!(h.get("user-agent").unwrap(), MIRROR_UA);
    // h1.1 裸 SendRequest 不自动生成 Host：剥旧 host 后必须注入目标 URL 的 host。
    assert_eq!(h.get("host").unwrap(), "gh-proxy.com", "必须注入目标镜像 host");
    let uri = req.uri().to_string();
    assert!(
        uri.starts_with("https://gh-proxy.com/https://raw.githubusercontent.com/"),
        "拼 URL 形态: {uri}"
    );
}

/// 实网回归：h2 拉 Range 段，体必须读满 content-length（回归"头正常体 0B EOF"）。
#[tokio::test]
#[ignore]
async fn mirror_h2_body_probe() {
    let mut tls = None;
    for attempt in 1..=3 {
        match crate::robot::hands::dial_tls_simple("gh-proxy.org").await {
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
    // 验证点：体必须读满 content-length（回归"头正常体 0B EOF"）。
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

