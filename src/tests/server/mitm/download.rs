//! download 门判定纯逻辑测试（镜像竞速直通版，不碰网络）。
use super::*;
use crate::server::mitm::download::download_picker::clone_with_range;

/// 装种子路由表（空目录 serial_load 触发种子重建）：门判定查表用。
/// 守住全局锁到测试结束，防其他测试换表。
fn install_seed_table() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = std::env::temp_dir().join("gitport_download_gate_seed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::pool::serial_load(&dir, Vec::new(), None);
}

#[test]
fn gate_accepts_only_four_classes() {
    install_seed_table();
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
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
    install_seed_table();
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let path = "/o/r/releases/download/v1/a.zip";
    assert!(admissible(&http::Method::GET, "github.com", path));
    assert!(!admissible(&http::Method::HEAD, "github.com", path));
    assert!(!admissible(&http::Method::GET, "github.com", "/o/r"));
}

#[test]
fn release_download_path_shape_not_too_loose() {
    install_seed_table();
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    assert!(is_download_class(
        "github.com",
        "/cli/cli/releases/download/v2.0.0/gh.zip"
    ));
    assert!(!is_download_class("github.com", "/o/r/releases"));
    assert!(!is_download_class("github.com", "/o/r/releases/tag/v1"));
    assert!(!is_download_class("api.github.com", "/repos/o/r/releases/assets/1"));
}

/// 续传 Range 值：绝对起点 = 原起点 + 已交付；终点沿用原区间（无则开区间）。
#[test]
fn continuation_range_math() {
    assert_eq!(
        continuation_range(1000, 500, Some(9999)).unwrap(),
        "bytes=1500-9999"
    );
    assert_eq!(continuation_range(0, 65536, None).unwrap(), "bytes=65536-");
    assert_eq!(continuation_range(0, 0, Some(9)).unwrap(), "bytes=0-9");
    assert!(continuation_range(0, 100, Some(99)).is_err(), "已交付越界必须拒绝");
}

/// Range 请求头解析：闭区间/开区间收，后缀与多段范围拒收（不包看门狗）。
#[test]
fn request_range_parse() {
    assert_eq!(parse_range("bytes=0-99"), Some((0, Some(99))));
    assert_eq!(parse_range("bytes=100-"), Some((100, None)));
    assert_eq!(parse_range("bytes=0-"), Some((0, None)));
    assert_eq!(parse_range("bytes=-500"), None, "后缀范围不认识");
    assert_eq!(parse_range("bytes=0-9,20-29"), None, "多段范围不认识");
    assert_eq!(parse_range("items=0-9"), None);
}

/// Content-Range 解析：常规/星号总长/未知终点。
#[test]
fn content_range_parse() {
    assert_eq!(
        parse_content_range("bytes 100-999/8000"),
        Some((Some(100), Some(999), Some(8000)))
    );
    assert_eq!(
        parse_content_range("bytes 0-9/*"),
        Some((Some(0), Some(9), None))
    );
    assert_eq!(
        parse_content_range("bytes */8000"),
        Some((None, None, Some(8000)))
    );
    assert_eq!(parse_content_range("nope"), None);
}

/// 续传响应对齐校验：起点错/终点错/总长错各拦一处，全对放行。
#[test]
fn content_range_alignment() {
    let mut hm = http::HeaderMap::new();
    hm.insert(
        "content-range",
        http::HeaderValue::from_static("bytes 1500-9999/10000"),
    );
    assert!(content_range_mismatch(&hm, 1500, Some(9999), Some(10000)).is_none());
    assert!(content_range_mismatch(&hm, 1600, Some(9999), Some(10000)).is_some(), "起点不符必须拦");
    assert!(
        content_range_mismatch(&hm, 1500, Some(8888), Some(10000)).is_some(),
        "终点不符必须拦"
    );
    assert!(
        content_range_mismatch(&hm, 1500, Some(9999), Some(9999)).is_some(),
        "总长不符必须拦"
    );
    // 无 Content-Range：不在此拦（起点对齐由刀口校验兜住）。
    let empty = http::HeaderMap::new();
    assert!(content_range_mismatch(&empty, 1500, None, None).is_none());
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
