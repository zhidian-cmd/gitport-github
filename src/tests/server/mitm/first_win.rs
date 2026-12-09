//! 首包胜出：分流判据 + token 判据 + 响应可用性。

use super::{has_token, total_of, usable};

#[test]
fn token_private_only_direct() {
    assert!(has_token(
        "https://codeload.github.com/o/r/zip/refs/heads/main?token=ABC123"
    ));
    assert!(has_token(
        "https://codeload.github.com/o/r/zip/main?X-Amz-Signature=abc&X-Amz-Expires=60"
    ));
    assert!(!has_token(
        "https://codeload.github.com/o/r/zip/refs/heads/main"
    ));
    assert!(!has_token(
        "https://codeload.github.com/o/r/zip/main?foo=bar"
    ));
}

#[test]
fn usable_rejects_non_file() {
    let html = hyper::Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .body(())
        .unwrap();
    assert!(!usable(&html));

    let forbidden = hyper::Response::builder()
        .status(403)
        .header("content-type", "application/zip")
        .body(())
        .unwrap();
    assert!(!usable(&forbidden));

    let ok = hyper::Response::builder()
        .status(200)
        .header("content-type", "application/zip")
        .body(())
        .unwrap();
    assert!(usable(&ok));
}

#[test]
fn total_from_content_length() {
    let resp = hyper::Response::builder()
        .status(200)
        .header("content-length", "57408")
        .body(())
        .unwrap();
    assert_eq!(total_of(&resp), 57408);

    let partial = hyper::Response::builder()
        .status(206)
        .header("content-range", "bytes 0-57407/57408")
        .header("content-length", "57408")
        .body(())
        .unwrap();
    assert_eq!(total_of(&partial), 57408);

    let chunked = hyper::Response::builder().status(200).body(()).unwrap();
    assert_eq!(total_of(&chunked), 0);
}
