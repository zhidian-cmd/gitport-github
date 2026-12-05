//! download 门判定纯逻辑测试（镜像竞速直通版，不碰网络）。
use super::*;
use crate::server::mitm::switchboard::wants;
use crate::server::protocol;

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
    use crate::server::mitm::download::mirror::is_release_asset_path;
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
