//! 管的钉子：图片夹层宽限清扫（保鲜期 + 7 天内不删、超了才删）。
//! 目录覆盖是进程级单值，全局状态用例共用一把锁串行。

use super::super::store;
use super::super::tmpdir;
use std::sync::MutexGuard;

fn own_dir(tag: &str) -> (std::path::PathBuf, MutexGuard<'static, ()>) {
    let guard = tmpdir::dir_guard();
    let dir = tmpdir::fresh_dir("gitport_manage_", tag);
    *store::STORE_DIR_OVERRIDE.lock().unwrap_or_else(|p| p.into_inner()) = Some(dir.clone());
    (dir, guard)
}

fn put_avatar(dir: &std::path::Path, url: &str, stale_hours_ago: u64) {
    let path = dir.join(crate::util::stable_hash16(url));
    std::fs::create_dir_all(dir).unwrap();
    let born = (crate::util::now_ms() as i64) - (stale_hours_ago as i64 * 3600 * 1000);
    let hdrs = vec![vec![
        store::STORED_AT.to_string(),
        born.to_string(),
    ]];
    let body = b"img".to_vec();
    std::fs::write(&path, super::super::entry::encode(url, &hdrs, &body)).unwrap();
}

/// 宽限清扫：超保鲜期但在 7 天宽限内的条目保留（等管重拉覆盖），超宽限的删。
#[test]
fn sweep_images_grace_window() {
    let (dir, _g) = own_dir("grace");
    // 头像保鲜期 24h：25h 前出生 = 过期但宽限内；8 天前 = 超宽限；1h 前 = 新鲜。
    put_avatar(&dir, "https://avatars.githubusercontent.com/u/1", 25);
    put_avatar(&dir, "https://avatars.githubusercontent.com/u/2", 24 * 8);
    put_avatar(&dir, "https://avatars.githubusercontent.com/u/3", 1);
    store::sweep_images();
    assert!(
        dir.join(crate::util::stable_hash16("https://avatars.githubusercontent.com/u/1")).exists(),
        "过期但宽限内的条目必须保留"
    );
    assert!(
        !dir.join(crate::util::stable_hash16("https://avatars.githubusercontent.com/u/2")).exists(),
        "超保鲜期+7 天宽限的条目应被删"
    );
    assert!(
        dir.join(crate::util::stable_hash16("https://avatars.githubusercontent.com/u/3")).exists(),
        "新鲜条目必须保留"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 无出生戳的条目不参与宽限清扫（head_of 取不到出生戳就跳过）。
#[test]
fn sweep_images_skips_entries_without_stored_at() {
    let (dir, _g) = own_dir("nostamp");
    let url = "https://avatars.githubusercontent.com/u/9";
    let path = dir.join(crate::util::stable_hash16(url));
    std::fs::create_dir_all(&dir).unwrap();
    let hdrs = vec![vec!["content-type".to_string(), "image/png".to_string()]];
    std::fs::write(&path, super::super::entry::encode(url, &hdrs, b"img")).unwrap();
    store::sweep_images();
    assert!(path.exists(), "无出生戳的条目不许被清扫误删");
    let _ = std::fs::remove_dir_all(&dir);
}
