//! 总机钉子：缓存门的行限定（cache_row_open）——
//! github.com 首页行要恰好 `/`；viewscreen 行要资产后缀（端点路径走直连）；其余行全域。

use crate::server::mitm::switchboard::cache_row_open;

/// github.com 首页行：恰好 `/`，带查询串的变体和其余路径都不进缓存。
#[test]
fn home_row_limit_is_literal() {
    assert!(cache_row_open("github.com", "/"));
    assert!(!cache_row_open("github.com", "/?tab=repos"));
    assert!(!cache_row_open("github.com", "/features"));
    assert!(!cache_row_open("github.com", "/octocat/repo"));
}

/// viewscreen 行：js/css/font 后缀进缓存（大小写不敏感、query 不碍事），
/// 无资产后缀的端点路径（/markdown/mermaid）不进缓存。
#[test]
fn viewscreen_row_limit_is_asset_suffix() {
    assert!(cache_row_open(
        "viewscreen.githubusercontent.com",
        "/static/assets/mermaidMarkdown-20b4b27c.js"
    ));
    assert!(cache_row_open(
        "viewscreen.githubusercontent.com",
        "/static/assets/mermaid-20b4b27c.CSS"
    ));
    assert!(cache_row_open(
        "viewscreen.githubusercontent.com",
        "/static/fonts/mono.woff2?raw=1"
    ));
    assert!(!cache_row_open(
        "viewscreen.githubusercontent.com",
        "/markdown/mermaid?docs_host=https%3A%2F%2Fdocs.github.com&color_mode=light"
    ));
    assert!(!cache_row_open("viewscreen.githubusercontent.com", "/render"));
    // query 里的扩展名不算。
    assert!(!cache_row_open(
        "viewscreen.githubusercontent.com",
        "/markdown/mermaid?render=x.js"
    ));
}

/// 其余行全域（表里没有限定要求的 host 恒放行）。
#[test]
fn other_rows_are_domain_wide() {
    assert!(cache_row_open("camo.githubusercontent.com", "/anything/noext"));
    assert!(cache_row_open("raw.githubusercontent.com", "/o/r/main.c"));
    assert!(cache_row_open("github.githubassets.com", "/assets/x.js"));
}
