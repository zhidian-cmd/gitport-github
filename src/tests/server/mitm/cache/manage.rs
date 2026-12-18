//! 管的钉子：清扫节流（距上次超 10 分钟才触发、CAS 抢占只赢一个）、图片夹层超龄清扫、
//! keep mtime 清扫、首页过期条目删除。目录覆盖是进程级单值，全局状态用例共用一把锁串行。

use super::super::store;
use super::super::tmpdir;
use std::sync::atomic::Ordering;
use std::sync::MutexGuard;

fn own_dir(tag: &str) -> (std::path::PathBuf, MutexGuard<'static, ()>) {
    let guard = tmpdir::dir_guard();
    let dir = tmpdir::fresh_dir("gitport_manage_", tag);
    *store::STORE_DIR_OVERRIDE.lock().unwrap_or_else(|p| p.into_inner()) = Some(dir.clone());
    super::super::index::init_test(&dir);
    (dir, guard)
}

fn put_avatar(dir: &std::path::Path, url: &str, stale_hours_ago: u64) {
    let name = crate::util::stable_hash16(url);
    let path = dir.join(&name);
    std::fs::create_dir_all(dir).unwrap();
    let hdrs = vec![vec!["content-type".to_string(), "image/png".to_string()]];
    std::fs::write(&path, super::super::entry::encode(url, &hdrs, b"img")).unwrap();
    // 时间戳权威在索引：登记条目，ts 拨到 stale_hours_ago 小时前。
    let past = crate::util::now_ms().saturating_sub(stale_hours_ago * 3600 * 1000);
    super::super::index::put(url, "images", name, past);
}

// ---------- 清扫节流 ----------

/// 节流判定钉子：从未清扫（0）视为到期；周期内不重复触发；满一个周期触发。
#[test]
fn sweep_due_throttles() {
    use super::sweep_due;
    assert!(sweep_due(0, 1000), "从未清扫必须触发");
    assert!(!sweep_due(1000, 1000 + 599_999), "周期内不许重复触发");
    assert!(sweep_due(1000, 1000 + 600_000), "满一个周期触发");
}

/// 抢占钉子：到期唤起会盖上时间戳；周期内再调不重复抢占（时间戳不变）。
#[tokio::test]
async fn sweep_if_due_claims_and_updates() {
    let (dir, _g) = own_dir("sweepif");
    super::LAST_SWEEP_MS.store(0, Ordering::Relaxed);
    super::sweep_if_due(&log_sink());
    let stamped = super::LAST_SWEEP_MS.load(Ordering::Relaxed);
    assert_ne!(stamped, 0, "抢占后必须盖上时间戳");

    // 周期内再调：时间戳保持不变（没被重复抢占）。
    super::LAST_SWEEP_MS.store(crate::util::now_ms(), Ordering::Relaxed);
    super::sweep_if_due(&log_sink());
    let after = super::LAST_SWEEP_MS.load(Ordering::Relaxed);
    assert!(
        (after as i64 - crate::util::now_ms() as i64).abs() < 5000,
        "周期内再调不许重新盖戳"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// 清扫删线钉子：31 天无人访问的冷条目删，远未到线（25h/1h）的保留。
#[test]
fn sweep_images_grace_window() {
    let (dir, _g) = own_dir("grace");
    put_avatar(&dir, "https://avatars.githubusercontent.com/u/1", 25);
    put_avatar(&dir, "https://avatars.githubusercontent.com/u/2", 31 * 24);
    put_avatar(&dir, "https://avatars.githubusercontent.com/u/3", 1);
    store::sweep_images();
    assert!(
        dir.join(crate::util::stable_hash16("https://avatars.githubusercontent.com/u/1")).exists(),
        "未到 31 天删线的条目必须保留"
    );
    assert!(
        !dir.join(crate::util::stable_hash16("https://avatars.githubusercontent.com/u/2")).exists(),
        "31 天无人访问的条目应被删"
    );
    assert!(
        dir.join(crate::util::stable_hash16("https://avatars.githubusercontent.com/u/3")).exists(),
        "新鲜条目必须保留"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn put_home(dir: &std::path::Path, url: &str) -> std::path::PathBuf {
    let name = crate::util::stable_hash16(url);
    let path = dir.join(&name);
    std::fs::create_dir_all(dir).unwrap();
    let hdrs = vec![vec!["content-type".to_string(), "text/html".to_string()]];
    std::fs::write(&path, super::super::entry::encode(url, &hdrs, b"<html></html>")).unwrap();
    super::super::index::put(url, "keep", name, crate::util::now_ms());
    path
}

fn log_sink() -> crate::util::LogFn {
    std::sync::Arc::new(|_: &str| {})
}

/// 首页过期条目删除：remove 直接删文件，下一次请求未命中随请求存新。
#[test]
fn remove_deletes_entry_file() {
    let (dir, _g) = own_dir("home-exp");
    let url = "https://github.com/";
    let path = put_home(&dir, url);
    store::remove(url, "github.com");
    assert!(!path.exists(), "过期的首页条目必须被删除");
    let _ = std::fs::remove_dir_all(&dir);
}

/// keep 清扫钉子：索引时间戳超 7 天的清掉，新近的不动；目录覆盖下文件直接写在覆盖根。
#[test]
fn sweep_keep_deletes_only_old_mtime() {
    let (dir, _g) = own_dir("keep-sweep");
    let old_url = "https://github.com/old";
    let fresh_url = "https://github.com/fresh";
    let old = dir.join(crate::util::stable_hash16(old_url));
    let fresh = dir.join(crate::util::stable_hash16(fresh_url));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&old, b"x").unwrap();
    std::fs::write(&fresh, b"x").unwrap();
    let past = crate::util::now_ms().saturating_sub(8 * 24 * 3600 * 1000);
    super::super::index::put(old_url, "keep", crate::util::stable_hash16(old_url), past);
    super::super::index::put(fresh_url, "keep", crate::util::stable_hash16(fresh_url), crate::util::now_ms());
    store::sweep_keep();
    assert!(!old.exists(), "索引时间戳超 7 天的 keep 条目应被清扫");
    assert!(fresh.exists(), "新近的 keep 条目必须保留");
    let _ = std::fs::remove_dir_all(&dir);
}
