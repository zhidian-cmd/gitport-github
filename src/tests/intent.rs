//! 分诊表钉子：三键命中、后缀字典展开、剥查询串、通配、不中直连、键值方向。

use super::{intent_of, is_download_host, is_media_suffix, Intent};

#[test]
fn intercept_hits() {
    assert_eq!(intent_of("collector.github.com", "/x"), Some(Intent::Intercept));
    assert_eq!(intent_of("alive.github.com", "/"), Some(Intent::Intercept));
    assert_eq!(intent_of("ads.pixiv.net", "/any"), Some(Intent::Intercept));
    // 通配：遥测浏览器端点前缀。
    assert_eq!(
        intent_of("api.github.com", "/_private/browser/errors"),
        Some(Intent::Intercept)
    );
    assert_eq!(intent_of("api.github.com", "/graphql"), None);
}

#[test]
fn download_hits() {
    assert_eq!(
        intent_of("codeload.github.com", "/o/r/zip/main"),
        Some(Intent::Download)
    );
    assert_eq!(
        intent_of("objects.githubusercontent.com", "/x"),
        Some(Intent::Download)
    );
    // 下载键供建通道竞速分类。
    assert!(is_download_host("codeload.github.com"));
    assert!(!is_download_host("github.com"));
    // 图片 CDN 在下载键里供竞速，但总机分诊时按缓存处理（is_media_cdn 例外）。
    assert_eq!(
        intent_of("user-images.githubusercontent.com", "/x.png"),
        Some(Intent::Download)
    );
    assert!(super::is_media_cdn("user-images.githubusercontent.com"));
    assert!(!super::is_media_cdn("release-assets.githubusercontent.com"));
}

#[test]
fn cache_hits() {
    // 首页精确网址。
    assert_eq!(intent_of("github.com", "/"), Some(Intent::Cache));
    assert_eq!(intent_of("github.com", ""), Some(Intent::Cache));
    // worker 资产通配。
    assert_eq!(
        intent_of("github.com", "/assets-cdn/worker/chunk-11852-7a9b.js"),
        Some(Intent::Cache)
    );
    // 全域缓存行。
    assert_eq!(
        intent_of("camo.githubusercontent.com", "/anything"),
        Some(Intent::Cache)
    );
    // 资产后缀字典（viewscreen）。
    assert_eq!(
        intent_of("viewscreen.githubusercontent.com", "/static/a.mermaid.js"),
        Some(Intent::Cache)
    );
    assert_eq!(
        intent_of("viewscreen.githubusercontent.com", "/static/a.CSS"),
        Some(Intent::Cache)
    );
    assert_eq!(
        intent_of("viewscreen.githubusercontent.com", "/markdown/mermaid"),
        None
    );
}

#[test]
fn query_stripped_before_match() {
    // 带 token/签名的查询串剥掉后仍命中同一键。
    assert_eq!(
        intent_of("github.githubassets.com", "/assets/x.js?token=abc&X-Amz-Signature=deadbeef"),
        Some(Intent::Cache)
    );
    // 带 query 的首页仍命中。
    assert_eq!(intent_of("github.com", "/?tab=repos"), Some(Intent::Cache));
}

#[test]
fn media_suffix_dict() {
    assert!(is_media_suffix("/a/b/c.png"));
    assert!(is_media_suffix("/a/b/c.WEBP?token=x"));
    assert!(!is_media_suffix("/a/b/c.js"));
    assert!(!is_media_suffix("/a/b/noext"));
}

#[test]
fn miss_goes_direct() {
    assert_eq!(intent_of("github.com", "/features"), None);
    assert_eq!(intent_of("example.com", "/"), None);
    assert_eq!(intent_of("api.github.com", "/graphql"), None);
}
