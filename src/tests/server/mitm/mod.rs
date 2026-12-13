use super::*;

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

/// no-store 开闸：出口一律覆写 cache-control，上游的 immutable/must-revalidate 全让位。
#[test]
fn write_upstream_forces_no_store() {
    let (log, _lines) = abort_log();
    let info = UpstreamInfo::default();
    let resp = hyper::Response::builder()
        .status(200)
        .header("cache-control", "public, max-age=31536000, immutable")
        .body(upstream::full_body(Bytes::from_static(b"js")))
        .unwrap();
    let resp = write_upstream(
        &log,
        resp,
        "shard",
        &info,
        "github.githubassets.com",
        "/assets/a.js",
        false,
    );
    assert_eq!(
        resp.headers().get("cache-control").unwrap(),
        "no-store",
        "出口必须覆写为 no-store"
    );
}

/// 掐断监视日志收集器。
fn abort_log() -> (LogFn, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let lines: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let sink = lines.clone();
    let log: LogFn = std::sync::Arc::new(move |s: &str| {
        sink.lock().unwrap().push(s.to_string());
    });
    (log, lines)
}

fn has_line(lines: &std::sync::Mutex<Vec<String>>, needle: &str) -> bool {
    lines.lock().unwrap().iter().any(|l| l.contains(needle))
}

/// 未交付完就被丢 = 记一行「[放弃]」；读完再丢、304、资产域 = 静默。
#[tokio::test]
async fn abort_watch_logs_only_when_delivery_incomplete() {
    let (log, lines) = abort_log();
    let info = UpstreamInfo::default();

    // ① github.com GET，体没读就丢 → 记。
    let resp = hyper::Response::builder()
        .status(200)
        .body(upstream::full_body(Bytes::from_static(b"payload")))
        .unwrap();
    let resp = write_upstream(&log, resp, "direct", &info, "github.com", "/abort-pending", true);
    drop(resp);
    assert!(
        has_line(&lines, "[放弃] github.com/abort-pending"),
        "未交付完被丢必须留痕"
    );

    // ② 读到流末再丢 → 不记。
    let resp = hyper::Response::builder()
        .status(200)
        .body(upstream::full_body(Bytes::from_static(b"payload")))
        .unwrap();
    let resp = write_upstream(&log, resp, "direct", &info, "github.com", "/abort-drained", true);
    let (_, body) = resp.into_parts();
    let collected = http_body_util::BodyExt::collect(body).await.unwrap();
    assert_eq!(collected.to_bytes(), &b"payload"[..]);
    assert!(
        !has_line(&lines, "[放弃] github.com/abort-drained"),
        "交付完成不许记掐断, 实录: {:?}",
        lines.lock().unwrap()
    );

    // ③ 304 无体，未读即丢 → 不记。
    let resp = hyper::Response::builder()
        .status(304)
        .body(upstream::empty_body())
        .unwrap();
    let resp = write_upstream(&log, resp, "direct", &info, "github.com", "/abort-notmod", true);
    drop(resp);
    assert!(
        !has_line(&lines, "[放弃] github.com/abort-notmod"),
        "无体响应没有掐断语义"
    );

    // ④ 资产域不在监视范围。
    let resp = hyper::Response::builder()
        .status(200)
        .body(upstream::full_body(Bytes::from_static(b"js")))
        .unwrap();
    let resp = write_upstream(
        &log,
        resp,
        "shard",
        &info,
        "github.githubassets.com",
        "/assets/a.js",
        true,
    );
    drop(resp);
    assert!(
        !has_line(&lines, "[放弃] github.githubassets.com/assets/a.js"),
        "资产域不包监视"
    );
}

/// 上游错误帧透传：错在上游不怪浏览器，不当掐断记。
#[tokio::test]
async fn abort_watch_ignores_upstream_errors() {
    let (log, lines) = abort_log();
    let info = UpstreamInfo::default();
    let err_body: upstream::BoxBody = BoxBody::new(http_body_util::StreamBody::new(
        futures_util::stream::once(async {
            Err::<Frame<Bytes>, _>(std::io::Error::other("upstream boom"))
        }),
    ));
    let resp = hyper::Response::builder()
        .status(200)
        .body(err_body)
        .unwrap();
    let resp = write_upstream(&log, resp, "direct", &info, "github.com", "/abort-err", true);
    let (_, body) = resp.into_parts();
    assert!(http_body_util::BodyExt::collect(body).await.is_err());
    assert!(
        !has_line(&lines, "[放弃] github.com/abort-err"),
        "上游错帧不许记成浏览器掐断, 实录: {:?}",
        lines.lock().unwrap()
    );
}
