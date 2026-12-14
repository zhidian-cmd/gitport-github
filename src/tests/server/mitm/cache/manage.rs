//! 管的钉子：清扫节流（距上次超 10 分钟才触发、CAS 抢占只赢一个）、图片夹层宽限清扫、
//! keep mtime 清扫、首页过期条目删除。目录覆盖是进程级单值，全局状态用例共用一把锁串行。

use super::super::store;
use super::super::tmpdir;
use std::sync::atomic::Ordering;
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

/// 宽限清扫：超保鲜期但在 7 天宽限内的条目保留（等续期覆盖），超宽限的删。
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

// ---------- 首页过期条目：取唤起删除（不续期，见 take.rs） ----------

fn put_home(dir: &std::path::Path, url: &str, born_ms: u64) -> std::path::PathBuf {
    let path = dir.join(crate::util::stable_hash16(url));
    std::fs::create_dir_all(dir).unwrap();
    let hdrs = vec![vec![store::STORED_AT.to_string(), born_ms.to_string()]];
    std::fs::write(&path, super::super::entry::encode(url, &hdrs, b"<html></html>")).unwrap();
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
    let now = crate::util::now_ms();
    let path = put_home(&dir, url, now - 8 * 24 * 3600 * 1000); // 8 天前出生：超 7 天保鲜期
    store::remove(url, "github.com");
    assert!(!path.exists(), "过期的首页条目必须被删除");
    let _ = std::fs::remove_dir_all(&dir);
}

/// keep 清扫（管的定时一轮）：mtime 超 7 天的清掉，新近的不动（沿用现状判据）。
/// 目录覆盖下 dir_for 直接返回覆盖目录，文件写在覆盖根（与 store 测试同款风格）。
#[test]
fn sweep_keep_deletes_only_old_mtime() {
    let (dir, _g) = own_dir("keep-sweep");
    let old = dir.join(crate::util::stable_hash16("https://github.com/old"));
    let fresh = dir.join(crate::util::stable_hash16("https://github.com/fresh"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&old, b"x").unwrap();
    std::fs::write(&fresh, b"x").unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_millis(8 * 24 * 3600 * 1000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&old)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(past))
        .unwrap();
    store::sweep_keep();
    assert!(!old.exists(), "mtime 超 7 天的 keep 条目应被清扫");
    assert!(fresh.exists(), "新近的 keep 条目必须保留");
    let _ = std::fs::remove_dir_all(&dir);
}
