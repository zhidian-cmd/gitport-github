//! 索引表钉子：命中资产只改内存时间戳不写盘、debounce、超限按时间戳删旧且删索引、索引损坏重建。

use super::super::index;
use super::super::store;
use super::super::tmpdir;
use std::sync::atomic::Ordering;

fn own(tag: &str) -> (std::path::PathBuf, std::sync::MutexGuard<'static, ()>) {
    let guard = tmpdir::dir_guard();
    let dir = tmpdir::fresh_dir("gitport_index_", tag);
    *store::STORE_DIR_OVERRIDE.lock().unwrap_or_else(|p| p.into_inner()) = Some(dir.clone());
    index::init_test(&dir);
    (dir, guard)
}

fn js_hdrs() -> Vec<Vec<String>> {
    vec![vec!["content-type".to_string(), "application/javascript".to_string()]]
}

#[test]
fn debounce_needs_full_quiet_window() {
    assert!(!index::debounce_due(0, 10_000), "无改动不落盘");
    assert!(!index::debounce_due(1_000, 1_000 + 4_999), "未满 5 秒不落盘");
    assert!(index::debounce_due(1_000, 1_000 + 5_000), "满 5 秒应落盘");
}

/// 命中资产：索引时间戳就地刷新，文件 mtime 不变（不写盘）。
#[test]
fn asset_hit_refreshes_index_ts_not_file_mtime() {
    let (dir, _g) = own("asset-hit");
    let url = "https://x/a.js";
    let _ = store::put(url, "github.githubassets.com", 200, &js_hdrs(), b"a");
    index::set_ts(url, crate::util::now_ms().saturating_sub(10_000));
    let before = index::get(url).unwrap().ts;
    let name = index::get(url).unwrap().name;
    let fpath = dir.join(&name);
    let fbefore = std::fs::metadata(&fpath).unwrap().modified().unwrap();

    assert!(index::touch(url), "资产命中应刷新索引时间戳");
    assert!(index::get(url).unwrap().ts > before, "索引时间戳应刷到现在");
    let fafter = std::fs::metadata(&fpath).unwrap().modified().unwrap();
    assert_eq!(fafter, fbefore, "命中刷新只改内存，不写文件 mtime");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 落盘重载：flush_now 写出索引文件， init 从文件读回 url→名/时间戳映射。
#[test]
fn index_persists_and_reloads() {
    let (dir, _g) = own("persist");
    let url = "https://x/p.js";
    let _ = store::put(url, "github.githubassets.com", 200, &js_hdrs(), b"p");
    let ts = index::get(url).unwrap().ts;
    let name = index::get(url).unwrap().name;
    index::flush_now();
    assert!(dir.join("cache_index.json").exists(), "索引应落盘到 .cache 根");

    // 模拟重启：清内存再 init 读盘。
    index::init_test(&dir);
    index::init(&dir, std::sync::Arc::new(|_| {}));
    let reloaded = index::get(url).expect("重载后应命中");
    assert_eq!(reloaded.name, name);
    assert_eq!(reloaded.ts, ts);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 索引损坏/丢失：扫缓存文件头 key 重建 url→名映射。
#[test]
fn index_rebuilds_from_files() {
    let (dir, _g) = own("rebuild");
    let url = "https://x/r.js";
    let _ = store::put(url, "github.githubassets.com", 200, &js_hdrs(), b"r");
    let name = index::get(url).unwrap().name;
    // 删索引文件 + 清内存，重建应扫目录读文件头 key 找回。
    let _ = std::fs::remove_file(dir.join("cache_index.json"));
    index::init_test(&dir);
    index::init(&dir, std::sync::Arc::new(|_| {}));
    let rebuilt = index::get(url).expect("应从文件头 key 重建");
    assert_eq!(rebuilt.name, name);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 超限淘汰：按索引时间戳删最旧，删文件同时删索引记录。
#[test]
fn eviction_deletes_oldest_and_index_record() {
    let (dir, _g) = own("evict");
    store::STORE_CAP_OVERRIDE.store(3_000, Ordering::Relaxed);
    let old = "https://x/old.js";
    let mid = "https://x/mid.js";
    let new = "https://x/new.js";
    let _ = store::put(old, "github.githubassets.com", 200, &js_hdrs(), &[b'a'; 1_000]);
    index::set_ts(old, crate::util::now_ms().saturating_sub(10_000));
    let _ = store::put(mid, "github.githubassets.com", 200, &js_hdrs(), &[b'b'; 1_000]);
    let _ = store::put(new, "github.githubassets.com", 200, &js_hdrs(), &[b'c'; 1_000]);
    assert!(index::get(old).is_none(), "最旧条目索引记录应被删");
    assert!(store::take(old).is_none(), "最旧条目应被淘汰");
    assert!(store::take(mid).is_some(), "次新必须留住");
    assert!(store::take(new).is_some(), "最新必须留住");
    store::STORE_CAP_OVERRIDE.store(0, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}
