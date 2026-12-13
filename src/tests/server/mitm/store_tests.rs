//! 库存层钉子：roundtrip 与收录门 / 碰撞不串页 / LRU 淘汰保新 / 在途合并 / 命中摸新。
//! 目录覆盖与容量覆盖是进程级单值，全局状态用例共用一把锁串行。

use super::*;
use std::sync::MutexGuard;

static DIR_LOCK: Mutex<()> = Mutex::new(());

fn own_dir(tag: &str) -> (std::path::PathBuf, MutexGuard<'static, ()>) {
    let guard = DIR_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = std::env::temp_dir().join(format!("gitport_store_{}_{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    *STORE_DIR_OVERRIDE.lock().unwrap_or_else(|p| p.into_inner()) = Some(dir.clone());
    (dir, guard)
}

fn js_hdrs() -> Vec<Vec<String>> {
    vec![vec![
        "content-type".to_string(),
        "application/javascript".to_string(),
    ]]
}

fn html_hdrs() -> Vec<Vec<String>> {
    vec![vec!["content-type".to_string(), "text/html".to_string()]]
}

/// roundtrip：200+js 收、html 不收、404 不收、未知的当 miss。
#[test]
fn roundtrip_and_gate() {
    let (dir, _g) = own_dir("rt");
    put("https://x/a.js", 200, &js_hdrs(), b"body-a");
    let hit = take("https://x/a.js").expect("入库应命中");
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, &b"body-a"[..]);
    assert!(hit.hdrs.iter().any(|p| p[0] == "content-type"));

    put("https://x/err.html", 200, &html_hdrs(), b"<html/>");
    assert!(take("https://x/err.html").is_none(), "text/html 200 是错误页不收");

    put("https://x/gone.js", 404, &js_hdrs(), b"");
    assert!(take("https://x/gone.js").is_none(), "非 200 不收");

    assert!(take("https://x/never").is_none(), "未知 URL 当 miss");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 哈希碰撞自愈：文件在、键不符 = miss，坏文件当场删掉。
#[test]
fn collision_never_serves_wrong_url() {
    let (dir, _g) = own_dir("coll");
    let victim = "https://x/b.js";
    let path = dir.join(file_name(victim));
    let foreign = entry::encode("https://evil/other.js", &js_hdrs(), b"wrong");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&path, &foreign).unwrap();
    assert!(take(victim).is_none(), "键不符必须当 miss");
    assert!(!path.exists(), "坏条目应被删（自愈）");
    let _ = std::fs::remove_dir_all(&dir);
}

/// LRU：越界按 mtime 从旧到新删，最新的留住。
#[test]
fn lru_eviction_keeps_recent() {
    let (dir, _g) = own_dir("lru");
    STORE_CAP_OVERRIDE.store(3_000, Ordering::Relaxed);
    put("https://x/old.js", 200, &js_hdrs(), &[b'a'; 1_000]);
    backdate(&dir, "https://x/old.js"); // 保证 oldest 地位（mtime 分辨率足够但仍钉死）
    put("https://x/mid.js", 200, &js_hdrs(), &[b'b'; 1_000]);
    put("https://x/new.js", 200, &js_hdrs(), &[b'c'; 1_000]); // 越界触发淘汰
    assert!(take("https://x/old.js").is_none(), "最旧应被淘汰");
    assert!(take("https://x/mid.js").is_some(), "次新必须留住");
    assert!(take("https://x/new.js").is_some(), "最新必须留住");
    STORE_CAP_OVERRIDE.store(0, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 在途合并：join 拿到同一任务的订阅；finish 后订阅者收到结果、摘牌。
#[tokio::test]
async fn pending_merge_and_finish() {
    let (dir, _g) = own_dir("pend");
    let rx1 = start("https://x/inflight.js");
    let rx2 = join("https://x/inflight.js").expect("在途任务应可订阅");
    assert!(join("https://x/other.js").is_none(), "无在途任务返回 None");

    let c = Cached {
        status: 200,
        hdrs: js_hdrs(),
        body: Bytes::from_static(b"payload"),
    };
    finish("https://x/inflight.js", Ok(c.clone()));
    for rx in [rx1, rx2] {
        let got = wait(rx).await.expect("订阅者应收到结果");
        let got = got.expect("结果应为 Ok");
        assert_eq!(got.body, c.body);
    }
    assert!(join("https://x/inflight.js").is_none(), "收尾后摘牌");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 命中摸新：take 后 mtime 复活，LRU 记账以最近使用为准。
#[test]
fn take_touches_mtime() {
    let (dir, _g) = own_dir("touch");
    put("https://x/t.js", 200, &js_hdrs(), b"t");
    backdate(&dir, "https://x/t.js");
    let path = dir.join(file_name("https://x/t.js"));
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    take("https://x/t.js").expect("应命中");
    let after = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(after > before, "命中必须把 mtime 摸新");
    let _ = std::fs::remove_dir_all(&dir);
}
