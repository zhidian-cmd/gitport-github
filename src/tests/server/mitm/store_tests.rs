//! 库存层钉子：roundtrip 与收录门 / 碰撞不串页 / LRU 淘汰保新 / 在途合并 / 命中摸新。
//! 目录覆盖与容量覆盖是进程级单值，全局状态用例共用一把锁串行。

use super::store::*;
use super::tmpdir;
use crate::server::mitm::entry;
use bytes::Bytes;
use std::sync::atomic::Ordering;
use std::sync::MutexGuard;

fn own_dir(tag: &str) -> (std::path::PathBuf, MutexGuard<'static, ()>) {
    let guard = tmpdir::dir_guard();
    let dir = tmpdir::fresh_dir("gitport_store_", tag);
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
    put("https://x/a.js", "github.githubassets.com", 200, &js_hdrs(), b"body-a");
    let hit = take("https://x/a.js").expect("入库应命中");
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, &b"body-a"[..]);
    assert!(hit.hdrs.iter().any(|p| p[0] == "content-type"));

    put("https://x/err.html", "github.githubassets.com", 200, &html_hdrs(), b"<html/>");
    assert!(take("https://x/err.html").is_none(), "text/html 200 是错误页不收");

    put("https://x/gone.js", "github.githubassets.com", 404, &js_hdrs(), b"");
    assert!(take("https://x/gone.js").is_none(), "非 200 不收");

    assert!(take("https://x/never").is_none(), "未知 URL 当 miss");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 哈希碰撞自愈：文件在、键不符 = miss，坏文件当场删掉。
#[test]
fn collision_never_serves_wrong_url() {
    let (dir, _g) = own_dir("coll");
    let victim = "https://x/b.js";
    let path = dir.join(crate::util::stable_hash16(victim));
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
    put("https://x/old.js", "github.githubassets.com", 200, &js_hdrs(), &[b'a'; 1_000]);
    backdate(&dir, "https://x/old.js"); // 保证 oldest 地位（mtime 分辨率足够但仍钉死）
    put("https://x/mid.js", "github.githubassets.com", 200, &js_hdrs(), &[b'b'; 1_000]);
    put("https://x/new.js", "github.githubassets.com", 200, &js_hdrs(), &[b'c'; 1_000]); // 越界触发淘汰
    assert!(take("https://x/old.js").is_none(), "最旧应被淘汰");
    assert!(take("https://x/mid.js").is_some(), "次新必须留住");
    assert!(take("https://x/new.js").is_some(), "最新必须留住");
    STORE_CAP_OVERRIDE.store(0, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 在途合并：begin 原子原语——首者 Started、后来者 Joined 同一份；finish 后订阅者收到结果、摘牌。
#[tokio::test]
async fn pending_merge_and_finish() {
    let (dir, _g) = own_dir("pend");
    let rx1 = match begin("https://x/inflight.js") {
        Begin::Started(rx) => rx,
        Begin::Joined(_) => panic!("首者应是 Started"),
    };
    let rx2 = match begin("https://x/inflight.js") {
        Begin::Joined(rx) => rx,
        Begin::Started(_) => panic!("后来者应是 Joined"),
    };
    assert!(matches!(begin("https://x/other.js"), Begin::Started(_)));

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
    assert!(matches!(begin("https://x/inflight.js"), Begin::Started(_)), "收尾后摘牌");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 命中摸新：take 后 mtime 复活，LRU 记账以最近使用为准。
#[test]
fn take_touches_mtime() {
    let (dir, _g) = own_dir("touch");
    put("https://x/t.js", "github.githubassets.com", 200, &js_hdrs(), b"t");
    backdate(&dir, "https://x/t.js");
    let path = dir.join(crate::util::stable_hash16("https://x/t.js"));
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    take("https://x/t.js").expect("应命中");
    let after = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(after > before, "命中必须把 mtime 摸新");
    let _ = std::fs::remove_dir_all(&dir);
}

/// TTL 纯函数钉子：raw 10 分钟、其余 24h、无出生戳不过期、边界整点不过期。
#[test]
fn ttl_boundaries() {
    let min = 60 * 1000u64;
    assert!(is_expired("raw.githubusercontent.com", 1, 1 + 10 * min + 1), "raw 超 10 分钟过期");
    assert!(!is_expired("raw.githubusercontent.com", 1, 1 + 10 * min), "raw 整 10 分钟不过期");
    assert!(!is_expired("avatars.githubusercontent.com", 1, 1 + 23 * 60 * min), "头像 23h 不过期");
    assert!(is_expired("avatars.githubusercontent.com", 1, 1 + 24 * 60 * min + 1), "头像超 24h 过期");
    assert!(!is_expired("raw.githubusercontent.com", 0, u64::MAX), "无出生戳不过期");
}

/// take 级 TTL：出生戳过期的条目当 miss 并删文件自愈；命中结果不带出生戳伪头。
#[test]
fn take_expires_stale_entry() {
    let (dir, _g) = own_dir("ttl");
    let url = "https://avatars.githubusercontent.com/u/1?s=40&v=4";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let stale = now - 25 * 60 * 60 * 1000; // 25h 前
    let mut hdrs = js_hdrs();
    hdrs.push(vec![STORED_AT.to_string(), stale.to_string()]);
    let path = dir.join(crate::util::stable_hash16(url));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&path, entry::encode(url, &hdrs, b"img")).unwrap();
    assert!(take(url).is_none(), "过期条目必须当 miss");
    assert!(!path.exists(), "过期条目应被删（自愈）");

    // 新鲜条目：命中且出生戳剥离。
    let fresh = now - 1000;
    let mut hdrs2 = js_hdrs();
    hdrs2.push(vec![STORED_AT.to_string(), fresh.to_string()]);
    std::fs::write(&path, entry::encode(url, &hdrs2, b"img2")).unwrap();
    let hit = take(url).expect("新鲜条目应命中");
    assert_eq!(hit.body, &b"img2"[..]);
    assert!(
        !hit.hdrs.iter().any(|p| p[0] == STORED_AT),
        "出生戳不许回给浏览器"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
