//! 分诊表钉子：三键命中、后缀字典展开、剥查询串、通配、不中直连、键值方向。

use super::{intent_of, is_media_suffix, Intent};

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
    assert_eq!(
        intent_of("release-assets.githubusercontent.com", "/x"),
        Some(Intent::Download)
    );
    // 图片 CDN 归缓存键，不是下载端点。
    assert_eq!(
        intent_of("user-images.githubusercontent.com", "/x.png"),
        Some(Intent::Cache)
    );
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
fn shard_hits_pixiv_image_and_asset() {
    // 图片 CDN 全域：任意子域、任意路径。
    assert_eq!(intent_of("i.pximg.net", "/img-master/img/2024/01/01/x_p0.jpg"), Some(Intent::Shard));
    assert_eq!(intent_of("s.pximg.net", "/img/illust/123.png"), Some(Intent::Shard));
    // 主站/嵌入页：图片后缀与资产后缀都命中，剥查询串后判定。
    assert_eq!(intent_of("www.pixiv.net", "/img/illust/123.jpg?token=x"), Some(Intent::Shard));
    assert_eq!(intent_of("www.pixiv.net", "/assets/x.WEBP"), Some(Intent::Shard));
    assert_eq!(intent_of("www.pixiv.net", "/assets/app.js?v=1"), Some(Intent::Shard));
    assert_eq!(intent_of("embed.pixiv.net", "/fonts/x.woff2"), Some(Intent::Shard));
}

#[test]
fn shard_spares_pixiv_pages_and_github() {
    // pixiv 首页/接口不命中（无图片/资产后缀）→ 直连。
    assert_eq!(intent_of("www.pixiv.net", "/"), None);
    assert_eq!(intent_of("www.pixiv.net", "/ajax/user/illusts"), None);
    assert_eq!(intent_of("embed.pixiv.net", "/"), None);
    // 广告遥测仍归拦截键，没被分片表项抢走。
    assert_eq!(intent_of("ads.pixiv.net", "/any"), Some(Intent::Intercept));
    // GitHub 图片仍归缓存键，不受新增分片键影响。
    assert_eq!(intent_of("camo.githubusercontent.com", "/x.png"), Some(Intent::Cache));
    assert_eq!(intent_of("github.githubassets.com", "/assets/x.js"), Some(Intent::Cache));
}

#[test]
fn miss_goes_direct() {
    assert_eq!(intent_of("github.com", "/features"), None);
    assert_eq!(intent_of("example.com", "/"), None);
    assert_eq!(intent_of("api.github.com", "/graphql"), None);
}

/// 分诊表从 routes.json 装载：换表即时生效（按代际重建缓存），恢复后回到默认命中。
#[test]
fn intent_follows_loaded_table() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    use crate::robot::route_store::IntentRow;
    // 默认表：collector 归拦截；release 下载第一跳就转交，先于 github.com/ 缓存键命中。
    crate::intent::install_rows(crate::intent::default_rows());
    assert_eq!(intent_of("collector.github.com", "/x"), Some(Intent::Intercept));
    assert_eq!(
        intent_of("github.com", "/owner/repo/releases/download/v1/file.zip"),
        Some(Intent::Download),
        "release 下载须先于 github.com/ 缓存键命中"
    );
    // 换成一张把 collector 归缓存的表。
    crate::intent::install_rows(vec![IntentRow {
        intent: "cache".into(),
        patterns: vec!["collector.github.com".into()],
    }]);
    assert_eq!(intent_of("collector.github.com", "/x"), Some(Intent::Cache));
    assert_eq!(intent_of("codeload.github.com", "/x"), None, "非表内域名落直连");
    // 恢复默认表。
    crate::intent::install_rows(crate::intent::default_rows());
    assert_eq!(intent_of("collector.github.com", "/x"), Some(Intent::Intercept));
}
