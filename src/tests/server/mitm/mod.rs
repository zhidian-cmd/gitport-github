use super::*;

/// 库存承接标记能穿透响应组装到出口：缓存门盖了章的响应读得到标记，直连腿响应读不到。
/// 出口 no-store 只认这个标记，判据绑在控制流上，将来改 route 名或加缓存行都不会漂移。
#[test]
fn inventory_mark_survives_into_no_store_decision() {
    let mut resp = crate::server::mitm::cache::store::response_from_strings(
        200,
        &[],
        bytes::Bytes::new(),
        None,
    );
    resp.extensions_mut().insert(InventoryBacked);
    let (parts, _) = resp.into_parts();
    assert!(parts.extensions.get::<InventoryBacked>().is_some());

    let plain =
        crate::server::mitm::cache::store::response_from_strings(200, &[], bytes::Bytes::new(), None);
    let (parts, _) = plain.into_parts();
    assert!(parts.extensions.get::<InventoryBacked>().is_none());
}

/// raw 引路 302 静音的边界：只认 github.com + 3xx + /raw/ 路径段；其余跳转/域/路径都要留日志。
#[test]
fn raw_redirect_log_suppression_boundaries() {
    use http::StatusCode;
    let raw = "/ziyuanhuishequ/release-downloader/raw/main/screenshots/routes.png";
    assert!(is_raw_redirect("github.com", StatusCode::FOUND, raw));
    assert!(is_raw_redirect("github.com", StatusCode::MOVED_PERMANENTLY, raw));
    assert!(is_raw_redirect("github.com", StatusCode::FOUND, "/o/r/raw/main/x.png?v=1"));
    // 非 3xx 不动。
    assert!(!is_raw_redirect("github.com", StatusCode::OK, raw));
    assert!(!is_raw_redirect("github.com", StatusCode::NOT_FOUND, raw));
    // 非 github 域不动（raw.githubusercontent.com 的图片本体照常记日志）。
    assert!(!is_raw_redirect("raw.githubusercontent.com", StatusCode::FOUND, raw));
    // 非 raw 路径段不动（登录跳转、普通路径、含 raw 字样都不误伤）。
    assert!(!is_raw_redirect("github.com", StatusCode::FOUND, "/login?return_to=/x"));
    assert!(!is_raw_redirect("github.com", StatusCode::FOUND, "/o/r/blob/main/raw-data.png"));
    assert!(!is_raw_redirect("github.com", StatusCode::FOUND, "/raw"));
}

#[test]
fn telemetry_paths_intercepted_only() {
    use crate::server::mitm::switchboard::is_telemetry;
    assert!(is_telemetry(
        "api.github.com",
        "/_private/browser/rum?ddforward=x"
    ));
    assert!(is_telemetry("api.github.com", "/_private/browser/errors"));
    assert!(is_telemetry("collector.github.com", "/"));
    assert!(is_telemetry("alive.github.com", "/"));
    assert!(!is_telemetry("api.github.com", "/graphql"));
    assert!(!is_telemetry("api.github.com", "/search/suggestions"));
    assert!(!is_telemetry("github.com", "/_private/browser/rum"));
}

#[test]
fn stream_decision_contract() {
    use upstream::MAX_REPLAY_BODY;
    assert_eq!(
        stream_decision(
            &Method::POST,
            "/fastgh/fgit.git/git-receive-pack",
            Some(100)
        ),
        Some("git 智能协议")
    );
    assert_eq!(
        stream_decision(&Method::POST, "/fastgh/fgit.git/git-upload-pack", None),
        Some("git 智能协议")
    );
    assert_eq!(
        stream_decision(
            &Method::GET,
            "/fastgh/fgit.git/info/refs?service=git-receive-pack",
            None
        ),
        None
    );
    assert_eq!(
        stream_decision(
            &Method::PUT,
            "/some/upload",
            Some(MAX_REPLAY_BODY as u64 + 1)
        ),
        Some("声明超限")
    );
    assert_eq!(
        stream_decision(&Method::POST, "/api/x", Some(MAX_REPLAY_BODY as u64)),
        None
    );
    assert_eq!(stream_decision(&Method::POST, "/api/x", None), None);
    assert_eq!(stream_decision(&Method::GET, "/x", Some(u64::MAX)), None);
    assert_eq!(stream_decision(&Method::HEAD, "/x", Some(u64::MAX)), None);
}

/// 客户端掐断的文案只认断开类，真故障不能被静默吞掉。
#[test]
fn client_gone_text_only_matches_disconnects() {
    assert!(client_gone_text("error writing a body to connection"));
    assert!(client_gone_text("broken pipe (os error 32)"));
    assert!(client_gone_text("connection reset by peer"));
    assert!(client_gone_text("connection closed before message completed"));
    // 这些是代理侧/协议侧真问题，仍要打「服务层错误」。
    assert!(!client_gone_text("http2 handshake failed: unexpected frame"));
    assert!(!client_gone_text("TLS alert received"));
    assert!(!client_gone_text("service task panicked"));
}

/// 断开提示同 host 只留首条，第二个 host 不受影响。
#[test]
fn client_gone_log_is_first_per_host() {
    let a = quiet::first_time("client-gone", "gone-a.test");
    let again = quiet::first_time("client-gone", "gone-a.test");
    let b = quiet::first_time("client-gone", "gone-b.test");
    assert!(a, "首次应出声");
    assert!(!again, "同 host 第二次不再刷");
    assert!(b, "另一个 host 仍能出声");
    // 隧道解密用的是另一个 tag，不共用名额。
    assert!(quiet::first_time("tunnel", "gone-a.test"));
}

/// 被 301 踢回主站的死路径要认得出，正常的 archive 下载和别的主站路径不许误伤。
#[test]
fn codeload_alias_path_only_matches_kicked_back_zip() {
    assert!(codeload_alias_host(
        "github.com",
        "/zhidian-cmd/gitport-github/zip/refs/heads/main"
    )
    .is_some());
    assert!(codeload_alias_host("github.com", "/o/r/tar.gz/refs/tags/v1").is_some());
    assert!(codeload_alias_host(
        "github.com",
        "/zhidian-cmd/gitport-github/archive/refs/heads/main.zip"
    )
    .is_none());
    assert!(codeload_alias_host("github.com", "/o/r/zipball/main").is_none());
    assert!(codeload_alias_host("github.com", "/o/r/zip").is_none());
    assert!(codeload_alias_host("github.com", "/").is_none());
}

/// 死路径只在 github.com 上认；改 host 后路径一字不改发往 codeload，且不再回 3xx。
#[test]
fn codeload_alias_rewrites_host_keeps_path() {
    assert_eq!(
        codeload_alias_host("github.com", "/zhidian-cmd/gitport-github/zip/refs/heads/main"),
        Some("codeload.github.com")
    );
    assert_eq!(
        codeload_alias_host("github.com", "/o/r/tar.gz/refs/tags/v1"),
        Some("codeload.github.com")
    );
    // 已在 codeload 域、正常 archive、别的内容域都不触发。
    assert_eq!(
        codeload_alias_host("codeload.github.com", "/o/r/zip/refs/heads/main"),
        None
    );
    assert_eq!(
        codeload_alias_host("github.com", "/o/r/archive/refs/heads/main.zip"),
        None
    );
    assert_eq!(
        codeload_alias_host("raw.githubusercontent.com", "/o/r/zip/refs/heads/main"),
        None
    );

    let req = hyper::Request::builder()
        .uri("https://github.com/zhidian-cmd/gitport-github/zip/refs/heads/main")
        .body(upstream::empty_body())
        .unwrap();
    let alias = codeload_alias_host("github.com", req.uri().path()).unwrap();
    let out = upstream::upstream_request(&req, alias).unwrap();
    assert_eq!(
        out.uri().to_string(),
        "https://codeload.github.com/zhidian-cmd/gitport-github/zip/refs/heads/main"
    );
}

/// 复用失败：超时写明响应超时(Ns)，真断链才叫连接已断。
#[test]
fn reuse_failure_text_keeps_timeout_and_broken_conn_apart() {
    use crate::server::mitm::switchboard::reuse_failure_text;
    use crate::server::upstream::ERR_BUDGET_TIMEOUT;
    assert_eq!(
        reuse_failure_text(ERR_BUDGET_TIMEOUT, Duration::from_secs(4)),
        "响应超时(4s) 放弃复用"
    );
    assert_eq!(
        reuse_failure_text("h2 发送: connection closed", Duration::from_secs(8)),
        "连接已断(h2 发送: connection closed)"
    );
}

/// no-store 只认库存承接标记（浏览器缓存让位库存），与 host 无关：无标记一律透传上游缓存策略。
#[test]
fn write_upstream_no_store_follows_inventory_mark() {
    let log: LogFn = std::sync::Arc::new(|_| {});
    let info = UpstreamInfo::default();
    let mk = |cc: &str| {
        hyper::Response::builder()
            .status(200)
            .header("cache-control", cc)
            .body(upstream::full_body(Bytes::from_static(b"js")))
            .unwrap()
    };
    // 有库存承接标记：覆写 no-store，哪怕 host 根本不在库存表里——判据只看标记。
    let mut marked = mk("public, max-age=31536000, immutable");
    marked.extensions_mut().insert(InventoryBacked);
    let resp = write_upstream(&log, marked, "store", &info, "www.pixiv.net", "/a.js");
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "no-store",
        "有库存承接标记必须覆写为 no-store"
    );
    // 无标记：上游缓存头原样透传，哪怕 host 是库存域——不再按域一刀切。
    let resp = write_upstream(
        &log,
        mk("public, max-age=31536000"),
        "direct",
        &info,
        "github.githubassets.com",
        "/assets/a.js",
    );
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "public, max-age=31536000",
        "无库存承接标记不写 no-store"
    );
}
