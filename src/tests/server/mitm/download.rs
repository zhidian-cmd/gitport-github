//! download 门判定纯逻辑测试（镜像竞速直通版，不碰网络）。
use super::*;

#[test]
fn gate_accepts_only_four_classes() {
    // release：大文件域 + /releases/download 路径
    assert!(is_download_class("github.com", "/o/r/releases/download/v1/a.zip"));
    assert!(is_download_class(
        "github.com",
        "/o/r/releases/latest/download/a.exe"
    ));
    // codeload
    assert!(is_download_class("codeload.github.com", "/o/r/zip/refs/heads/main"));
    // 图片 / 视频媒体 CDN
    assert!(is_download_class(
        "user-images.githubusercontent.com",
        "/x.png"
    ));
    assert!(is_download_class(
        "media.githubusercontent.com",
        "/v.mp4"
    ));
    // 已知小文件：头像 / raw / gist / 资产 / 普通域不进门
    assert!(!is_download_class(
        "avatars.githubusercontent.com",
        "/u/1"
    ));
    assert!(!is_download_class("raw.githubusercontent.com", "/o/r/main/a.rs"));
    assert!(!is_download_class(
        "gist.githubusercontent.com",
        "/x/raw/f"
    ));
    assert!(!is_download_class("github.com", "/o/r"));
    assert!(!is_download_class("api.github.com", "/repos/o/r"));
    // 大小写不敏感
    assert!(is_download_class("CODELOAD.GITHUB.COM", "/o/r/zip/master"));
}

#[test]
fn gate_admits_only_get_for_download_classes() {
    let path = "/o/r/releases/download/v1/a.zip";
    assert!(admissible(&http::Method::GET, "github.com", path));
    assert!(!admissible(&http::Method::HEAD, "github.com", path));
    assert!(!admissible(&http::Method::GET, "github.com", "/o/r"));
}

#[test]
fn release_download_path_shape_not_too_loose() {
    assert!(is_download_class(
        "github.com",
        "/cli/cli/releases/download/v2.0.0/gh.zip"
    ));
    assert!(!is_download_class("github.com", "/o/r/releases"));
    assert!(!is_download_class("github.com", "/o/r/releases/tag/v1"));
    assert!(!is_download_class("api.github.com", "/repos/o/r/releases/assets/1"));
}
