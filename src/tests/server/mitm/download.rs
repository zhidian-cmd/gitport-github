//! download 门判定纯逻辑测试（镜像竞速直通版，不碰网络）。
use super::*;
use crate::server::mitm::switchboard::wants;
use crate::server::mitm::download::download_picker::clone_with_range;

/// 总机资格判定：GET + 认得的 Range 才归门；无 Range / HEAD / 畸形 /
/// 多段 / 后缀 Range 一律不归（交总机原样转发）。
#[test]
fn gate_wants_get_with_parseable_range() {
    let mk = |method: http::Method, range: Option<&str>| {
        let mut b = hyper::Request::builder()
            .method(method)
            .uri("https://github.com/o/r/releases/download/v1/a.zip");
        if let Some(r) = range {
            b = b.header("range", r);
        }
        b.body(protocol::empty_body()).unwrap()
    };
    // 有界 / 开放区间：归门。
    assert!(wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=0-99")).headers()
    ));
    assert!(wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=100-")).headers()
    ));
    // 无 Range（浏览器整拉）：不归门，走总机普通通道。
    assert!(!wants(&http::Method::GET, mk(http::Method::GET, None).headers()));
    // HEAD 不归门。
    assert!(!wants(
        &http::Method::HEAD,
        mk(http::Method::HEAD, Some("bytes=0-9")).headers()
    ));
    // 后缀 / 多段 / 畸形 Range：不归门。
    assert!(!wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=-500")).headers()
    ));
    assert!(!wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=0-9,20-29")).headers()
    ));
    assert!(!wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("garbage")).headers()
    ));
}

/// release 路径形状判定（镜像链归属在用，不该放太松）。
#[test]
fn release_download_path_shape_not_too_loose() {
    use crate::server::mitm::download::download_picker::is_release_asset_path;
    assert!(is_release_asset_path(
        "github.com",
        "/cli/cli/releases/download/v2.0.0/gh.zip"
    ));
    assert!(is_release_asset_path(
        "github.com",
        "/cli/cli/releases/latest/download/gh.exe"
    ));
    assert!(!is_release_asset_path("github.com", "/o/r/releases"));
    assert!(!is_release_asset_path("github.com", "/o/r/releases/tag/v1"));
    assert!(!is_release_asset_path(
        "api.github.com",
        "/repos/o/r/releases/assets/1"
    ));
}

/// 静默定时器自唤醒：冻结到点 fired；数据到达前移 deadline 后重新计时不误触发。
/// 这是救援在真冻结（底层 body 不再唤醒 waker）时仍能触发的关键保证。
#[tokio::test]
async fn quiet_timer_fires_on_freeze_and_resets_on_data() {
    use std::task::Context;
    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let threshold = Duration::from_millis(60);

    let mut timer = QuietTimer::new();
    let mut last_data = Instant::now();

    // 刚挂表 / 短暂静默：都未到点
    assert!(!timer.poll(&mut cx, last_data, threshold));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!timer.poll(&mut cx, last_data, threshold));

    // 静默满阈值：到点自唤醒 fired（无需外部事件）
    tokio::time::sleep(threshold).await;
    assert!(
        timer.poll(&mut cx, last_data, threshold),
        "静默满阈值必须 fired"
    );

    // 数据到达：last_data 前移 → deadline 重建 → 重新计时，健康流不误触发
    last_data = Instant::now();
    assert!(
        !timer.poll(&mut cx, last_data, threshold),
        "数据到达后必须重置静默计时"
    );
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!timer.poll(&mut cx, last_data, threshold));
}

/// 零字节探测请求构造：Range 覆盖原值，其余头保留。
#[test]
fn clone_with_range_overrides_range_only() {
    let out = hyper::Request::builder()
        .method(http::Method::GET)
        .uri("https://github.com/o/r/releases/download/v1/a.zip")
        .header("accept", "*/*")
        .header("range", "bytes=100-999")
        .body(protocol::empty_body())
        .unwrap();
    let probe = clone_with_range(&out, "bytes=0-0").unwrap();
    assert_eq!(
        probe.headers().get("range").unwrap(),
        "bytes=0-0",
        "Range 必须被覆盖为 0-0"
    );
    assert_eq!(
        probe.headers().get("accept").unwrap(),
        "*/*",
        "其余头必须原样保留"
    );
    assert_eq!(probe.uri(), out.uri());
    drop(out);
}
