//! 镜像机器人测试：URL 模板、请求剥头、响应校验、链上竞速与熔断边界。
use super::*;
use crate::server::mitm::download::rack::balanced_index;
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
    let req = request_for_url(
        &out,
        &mirror_url("https://gh-proxy.com", "https://raw.githubusercontent.com/a/b"),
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

/// 实网验尸：h2 拉 Range 段，体必须读满 content-length（回归"头正常体 0B EOF"）。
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

/// 等价窗来源均衡：爬坡相近（差 ≤200ms）的通道按发放次数轮转——每个来源
/// 提供的通道都被均衡消耗；明显更快的（出窗）严格爬坡序优先；全未测爬坡
/// （补拨腿）视为全等价。
#[test]
fn balanced_index_rotates_among_equivalent_sources() {
    let ms = |v: u64| Some(Duration::from_millis(v));
    let mut served: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    // a(500ms) 与 b(700ms) 等价（500+200 窗含边界 700），c(850ms)/d(1900ms) 出窗。
    let ramps = [ms(500), ms(700), ms(850), ms(1900)];
    let labels = ["a", "b", "c", "d"];
    assert_eq!(balanced_index(&ramps, &labels, &served), 0, "全零发放取队首");
    served.insert("a".into(), 1);
    assert_eq!(balanced_index(&ramps, &labels, &served), 1, "a 发过一次, 等价窗内轮到 b");
    served.insert("b".into(), 1);
    assert_eq!(balanced_index(&ramps, &labels, &served), 0, "a/b 发平后再从队首轮起");
    // 慢档自家窗内（850/1000 差 150 ≤200）照常轮转均衡。
    let ramps2 = [ms(850), ms(1000)];
    let labels2 = ["c", "e"];
    let mut served2: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    served2.insert("c".into(), 3);
    assert_eq!(balanced_index(&ramps2, &labels2, &served2), 1);
    // fast(100ms) 与 x/y(≥1000ms) 差超 200ms 出窗：fast 明显更快，严格爬坡
    // 序优先，发放次数再多也轮不到慢档。
    let ramps3 = [ms(100), ms(1000), ms(1100)];
    let labels3 = ["fast", "x", "y"];
    let mut served3: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    served3.insert("fast".into(), 5);
    assert_eq!(balanced_index(&ramps3, &labels3, &served3), 0);
    // 全未测爬坡：全等价，跳开发过最多的 d0。
    let ramps4 = [None, None, None];
    let labels4 = ["d0", "d1", "d2"];
    let mut served4: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    served4.insert("d0".into(), 2);
    assert_eq!(balanced_index(&ramps4, &labels4, &served4), 1);
}

/// 镜像同站跟跳解析：相对路径贴 origin；同 host 绝对 URL 原样；跨站不跟。
#[test]
fn same_site_redirect_rules() {
    let cur = "https://gh.meali.top/https://github.com/o/r";
    assert_eq!(
        same_site_redirect(cur, "/https%3A/github.com/o/r").unwrap(),
        "https://gh.meali.top/https%3A/github.com/o/r",
        "相对路径贴 origin（CF 镜像 307 规范编码路径的形态）"
    );
    assert_eq!(
        same_site_redirect(cur, "https://gh.meali.top/x").unwrap(),
        "https://gh.meali.top/x",
        "同 host 绝对 URL 原样跟"
    );
    assert!(
        same_site_redirect(cur, "https://other.example/x").is_err(),
        "跨站跳转是镜像甩客, 不跟"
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

/// 阶段二钉子 5：镜像解析缓存——10 分钟内锁同 IP，过期后重新解析。
#[test]
fn mirror_dns_cache_pins_ip_until_expiry() {
    let host = "cache-test.example.invalid";
    // 清掉可能的历史项。
    mirror_dns().lock().unwrap().remove(host);
    assert!(dns_cached(host).is_none(), "初始无缓存");

    // 插一条当前时刻的解析结果。
    mirror_dns()
        .lock()
        .unwrap()
        .insert(host.to_string(), ("5.6.7.8".to_string(), std::time::Instant::now()));
    assert_eq!(dns_cached(host).as_deref(), Some("5.6.7.8"), "10 分钟内锁同 IP");
    assert_eq!(dns_cached(host).as_deref(), Some("5.6.7.8"), "再查仍同 IP（不串味）");

    // 把时刻挪到 11 分钟前：视为过期，不再命中。
    {
        let mut g = mirror_dns().lock().unwrap();
        g.insert(
            host.to_string(),
            ("5.6.7.8".to_string(), std::time::Instant::now() - Duration::from_secs(660)),
        );
    }
    assert!(dns_cached(host).is_none(), "过期后须重新解析");

    // 另一个域名不受影响（按域名分键）。
    mirror_dns()
        .lock()
        .unwrap()
        .insert("other.example.invalid".to_string(), ("9.9.9.9".to_string(), std::time::Instant::now()));
    assert_eq!(dns_cached("other.example.invalid").as_deref(), Some("9.9.9.9"));
    mirror_dns().lock().unwrap().clear();
}
