//! 发报员测试：响应校验、206 起点校验（Range 尺子统一解析）、同站跟跳规则。
use super::*;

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
    assert_eq!(
        stream_start_mismatch(Some("bytes=10-99"), &resp(206, "bytes 0-99/1000")),
        Some("206 起点不符: 要 10, 拿到 0".to_string()),
        "起点错位是字节错位，必须判失败"
    );
    assert_eq!(
        stream_start_mismatch(Some("bytes=0-99"), &resp(206, "")),
        Some("206 缺 Content-Range".to_string()),
        "206 没带 Content-Range 无法对齐, 判失败"
    );
}

/// 镜像跳转解析：相对路径贴 origin；同 host 绝对 URL 原样；跨站 = 甩单回答。
#[test]
fn same_site_redirect_rules() {
    let cur = "https://gh.meali.top/https://github.com/o/r";
    assert_eq!(
        same_site_redirect(cur, "/https%3A/github.com/o/r"),
        Redirect::Same("https://gh.meali.top/https%3A/github.com/o/r".into()),
        "相对路径贴 origin（CF 镜像 307 规范编码路径的形态）"
    );
    assert_eq!(
        same_site_redirect(cur, "https://gh.meali.top/x"),
        Redirect::Same("https://gh.meali.top/x".into()),
        "同 host 绝对 URL 原样跟"
    );
    assert_eq!(
        same_site_redirect(cur, "https://other.example/x"),
        Redirect::Kick("https://other.example/x".into()),
        "跨站跳转是甩单回答, 完整目标交门裁决"
    );
    assert!(matches!(
        same_site_redirect(cur, "ftp://other.example/x"),
        Redirect::Bad(_)
    ), "不认的 scheme 解析不了");
}
