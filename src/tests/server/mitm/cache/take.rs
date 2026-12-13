//! 取的钉子：首页行路径限定按字面比对——恰好 `/` 且无查询串，其余当没命中。

use super::is_home_exact;

#[test]
fn home_path_limit_is_literal() {
    let uri = |s: &str| s.parse::<http::Uri>().unwrap();
    // 精确命中：https://github.com/ 一个。
    assert!(is_home_exact(&uri("https://github.com/")));
    // 带查询串的变体不缓存。
    assert!(!is_home_exact(&uri("https://github.com/?tab=repos")));
    // 其余路径不缓存。
    assert!(!is_home_exact(&uri("https://github.com/features")));
    assert!(!is_home_exact(&uri("https://github.com/octocat/repo")));
}
