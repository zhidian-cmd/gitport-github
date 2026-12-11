/// 段数公式钉子：剩余 ÷128KB 向上取整，无顶格——几就是几，不稀碎不排队。
#[test]
fn strand_count_formula() {
    use super::{strand_count, SEGMENT_BYTES};
    // 剩余 1KB：1 段（不足一片也开一片）。
    assert_eq!(strand_count(1024), 1);
    // 剩余恰好 128KB：整 1 段。
    assert_eq!(strand_count(SEGMENT_BYTES), 1);
    // 剩余 128KB+1B：2 段（向上取整）。
    assert_eq!(strand_count(SEGMENT_BYTES + 1), 2);
    // 剩余 900KB：8 段（128×7=896 不够，向上取整）。
    assert_eq!(strand_count(900 * 1024), 8);
    // 剩余 6.875MB（7MB 总长减 128KB 初片）：55 段（顶格已废，是几开几）。
    assert_eq!(strand_count(7 * 1024 * 1024 - SEGMENT_BYTES), 55);
    // 剩余 63.875MB：511 段，无上限硬开。
    assert_eq!(strand_count(64 * 1024 * 1024 - SEGMENT_BYTES), 511);
}

/// 引路判定钉子：三域全域 + 媒体扩展名跨域命中，query 不碍事。
#[test]
fn takes_routing() {
    use crate::server::mitm::switchboard::takes;
    // 域级全域。
    assert!(takes("github.githubassets.com", "/assets/x.js"));
    assert!(takes("camo.githubusercontent.com", "/anything/noext"));
    assert!(takes(
        "viewscreen.githubusercontent.com",
        "/static/assets/7139-928d6cf155507665e54e.js"
    ));
    // 扩展名级：任何域。
    assert!(takes("github.com", "/doc/logo.svg"));
    assert!(takes("raw.githubusercontent.com", "/a/b/c.png?token=x"));
    assert!(takes("user-images.githubusercontent.com", "/v/demo.MP4"));
    assert!(takes("github.com", "/img/pic.JPEG"));
    // 不该接管的。
    assert!(!takes("github.com", "/repo/blob/dev/Cargo.toml"));
    assert!(!takes("api.github.com", "/repos/x/y"));
    assert!(!takes("github.com", "/search?q=.png")); // query 里的扩展名不算
}

/// h1 专路名单钉子：viewscreen 精确命中，其余域（含伪装后缀）不命中、仍走 h2 池。
#[test]
fn use_h1_list() {
    use super::use_h1;
    assert!(use_h1("viewscreen.githubusercontent.com"));
    assert!(!use_h1("github.githubassets.com"));
    assert!(!use_h1("camo.githubusercontent.com"));
    assert!(!use_h1("viewscreen.githubusercontent.com.evil.example"));
}
