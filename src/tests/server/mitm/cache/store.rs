//! 库存层钉子：roundtrip 与收录门 / 碰撞不串页 / LRU 淘汰保新 / 在途合并 / 摸新 / TTL。
//! 目录覆盖与容量覆盖是进程级单值，全局状态用例共用一把锁串行。

use super::*;
use super::super::entry;
use super::super::tmpdir;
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
    let _ = put("https://x/a.js", "github.githubassets.com", 200, &js_hdrs(), b"body-a");
    let (hit, at) = take("https://x/a.js").expect("入库应命中");
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, &b"body-a"[..]);
    assert!(hit.hdrs.iter().any(|p| p[0] == "content-type"));
    assert_ne!(at, 0, "出生戳应随命中传出（供取投邮箱给管）");

    let _ = put("https://x/err.html", "github.githubassets.com", 200, &html_hdrs(), b"<html/>");
    assert!(take("https://x/err.html").is_none(), "text/html 200 是错误页不收");

    let _ = put("https://x/gone.js", "github.githubassets.com", 404, &js_hdrs(), b"");
    assert!(take("https://x/gone.js").is_none(), "非 200 不收");

    assert!(take("https://x/never").is_none(), "未知 URL 当 miss");
    let _ = std::fs::remove_dir_all(&dir);
}

/// viewscreen 按资产待遇：js 过类型门入库可命中；text/html 200 是错误页被类型门拒收。
#[test]
fn viewscreen_is_treated_as_assets() {
    let (dir, _g) = own_dir("viewscreen");
    let url = "https://viewscreen.githubusercontent.com/static/assets/7139-928d6cf.js";
    let _ = put(url, "viewscreen.githubusercontent.com", 200, &js_hdrs(), b"js-body");
    let (hit, _at) = take(url).expect("viewscreen 的 js 应入库命中");
    assert_eq!(hit.body, &b"js-body"[..]);

    let html_url = "https://viewscreen.githubusercontent.com/static/placeholder";
    let _ = put(
        html_url,
        "viewscreen.githubusercontent.com",
        200,
        &html_hdrs(),
        b"<html>placeholder</html>",
    );
    assert!(take(html_url).is_none(), "viewscreen 的 text/html 200 是错误页，类型门必须拒收");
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

/// LRU：越界按 mtime 从旧到新删，最新的留住（淘汰由管的定时清扫触发，不再挂在写入路径）。
#[test]
fn lru_eviction_keeps_recent() {
    let (dir, _g) = own_dir("lru");
    STORE_CAP_OVERRIDE.store(3_000, Ordering::Relaxed);
    let _ = put("https://x/old.js", "github.githubassets.com", 200, &js_hdrs(), &[b'a'; 1_000]);
    backdate(&dir, "https://x/old.js"); // 保证 oldest 地位（mtime 分辨率足够但仍钉死）
    let _ = put("https://x/mid.js", "github.githubassets.com", 200, &js_hdrs(), &[b'b'; 1_000]);
    let _ = put("https://x/new.js", "github.githubassets.com", 200, &js_hdrs(), &[b'c'; 1_000]); // 越界
    sweep_assets(); // 管的定时清扫触发淘汰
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

/// 摸新：管的 touch 把 mtime 复活，LRU/清扫记账以最近使用为准（取命中不再摸新）。
#[test]
fn touch_refreshes_mtime() {
    let (dir, _g) = own_dir("touch");
    let _ = put("https://x/t.js", "github.githubassets.com", 200, &js_hdrs(), b"t");
    backdate(&dir, "https://x/t.js");
    let path = dir.join(crate::util::stable_hash16("https://x/t.js"));
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    take("https://x/t.js").expect("应命中");
    let untouched = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(untouched, before, "取命中不许摸新（取对磁盘只读）");
    touch("https://x/t.js", "github.githubassets.com");
    let after = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(after >= untouched, "管的 touch 必须把 mtime 摸新");
    let _ = std::fs::remove_dir_all(&dir);
}

/// TTL 纯函数钉子：raw 10 分钟、私图 30 分钟、其余 24h；资产类永不过期（URL 即内容指纹）。
#[test]
fn ttl_boundaries() {
    let min = 60 * 1000u64;
    assert!(is_expired("raw.githubusercontent.com", 1, 1 + 10 * min + 1), "raw 超 10 分钟过期");
    assert!(!is_expired("raw.githubusercontent.com", 1, 1 + 10 * min), "raw 整 10 分钟不过期");
    assert!(!is_expired("avatars.githubusercontent.com", 1, 1 + 23 * 60 * min), "头像 23h 不过期");
    assert!(is_expired("avatars.githubusercontent.com", 1, 1 + 24 * 60 * min + 1), "头像超 24h 过期");
    assert!(!is_expired("raw.githubusercontent.com", 0, u64::MAX), "无出生戳不过期");
    // 资产类（githubassets/viewscreen）：永不过期，重拉与按时间清扫都不该发生。
    assert!(
        !is_expired("github.githubassets.com", 1, u64::MAX),
        "githubassets 永不过期（URL 即内容指纹）"
    );
    assert!(
        !is_expired("viewscreen.githubusercontent.com", 1, u64::MAX),
        "viewscreen 永不过期（URL 即内容指纹）"
    );
}

/// take 级 TTL：取不判过期——出生戳过期的条目照样交旧（先顶上，管负责重拉覆盖），
/// 且命中结果不带出生戳伪头、出生戳随返回值传出。
#[test]
fn take_serves_stale_entry_without_judging_ttl() {
    let (dir, _g) = own_dir("ttl");
    let url = "https://avatars.githubusercontent.com/u/1?s=40&v=4";
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let stale = now - 25 * 60 * 60 * 1000; // 25h 前：头像保鲜期 24h，已过期
    let mut hdrs = js_hdrs();
    hdrs.push(vec![STORED_AT.to_string(), stale.to_string()]);
    let path = dir.join(crate::util::stable_hash16(url));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&path, entry::encode(url, &hdrs, b"img")).unwrap();
    let (hit, at) = take(url).expect("过期条目照样交旧（先顶上）");
    assert_eq!(hit.body, &b"img"[..]);
    assert_eq!(at, stale, "过期条目的出生戳应传出（管按它判过期重拉）");

    // 新鲜条目：命中且出生戳剥离、随返回值传出。
    let fresh = now - 1000;
    let mut hdrs2 = js_hdrs();
    hdrs2.push(vec![STORED_AT.to_string(), fresh.to_string()]);
    std::fs::write(&path, entry::encode(url, &hdrs2, b"img2")).unwrap();
    let (hit2, at2) = take(url).expect("新鲜条目应命中");
    assert_eq!(hit2.body, &b"img2"[..]);
    assert_eq!(at2, fresh, "出生戳应随命中传出");
    assert!(
        !hit2.hdrs.iter().any(|p| p[0] == STORED_AT),
        "出生戳不许回给浏览器"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- 续期钉子 ----------

fn log_sink() -> LogFn {
    std::sync::Arc::new(|_: &str| {})
}

/// 分类钉子：304 走续期、200 走覆盖、其余（404/403/500）回退整包重拉。
#[test]
fn probe_classification() {
    use super::classify_probe;
    use super::ProbeAction::*;
    assert!(matches!(classify_probe(304), Revalidate), "304 必须走续期");
    assert!(matches!(classify_probe(200), Replace), "200 必须走覆盖");
    assert!(matches!(classify_probe(404), Fallback));
    assert!(matches!(classify_probe(403), Fallback));
    assert!(matches!(classify_probe(500), Fallback));
}

/// 凭证 → 条件头钉子：有 etag/last-modified 就带对应条件头；没凭证空表（那次问询即整包重拉）。
#[test]
fn revalidate_conds_builds() {
    let empty = super::revalidate_conds(&None, &None);
    assert!(empty.is_empty(), "没凭证必须回退整包重拉（空条件头）");
    let both = super::revalidate_conds(
        &Some("\"a1\"".to_string()),
        &Some("Wed, 01 Jan 2026 00:00:00 GMT".to_string()),
    );
    assert_eq!(both.len(), 2);
    assert_eq!(both[0], ("if-none-match".to_string(), "\"a1\"".to_string()));
    assert_eq!(both[1].0, "if-modified-since");
}

/// 凭证提取钉子：头名大小写不敏感（条目头快照保留上游原始大小写）。
#[test]
fn header_of_case_insensitive() {
    let hdrs = vec![vec!["ETag".to_string(), "\"x\"".to_string()]];
    assert_eq!(super::header_of(&hdrs, "etag").as_deref(), Some("\"x\""));
}

/// 续期磁盘行为：只把出生戳更新到现在（保鲜期重新起算），内容与响应头（含凭证）原样保留。
#[test]
fn touch_revalidate_refreshes_stored_at_only() {
    let (dir, _g) = own_dir("reval");
    let url = "https://avatars.githubusercontent.com/u/7?s=40&v=4";
    let old = crate::util::now_ms() as i64 - 25 * 3600 * 1000; // 25h 前：头像保鲜期 24h，早已过期
    let hdrs = vec![
        vec!["content-type".to_string(), "image/png".to_string()],
        vec!["etag".to_string(), "\"v7\"".to_string()],
        vec![STORED_AT.to_string(), old.to_string()],
    ];
    let path = dir.join(crate::util::stable_hash16(url));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&path, entry::encode(url, &hdrs, b"png-bytes")).unwrap();
    super::touch_revalidate(url, "avatars.githubusercontent.com", &log_sink());

    let raw = std::fs::read(&path).unwrap();
    let e = entry::decode(&raw, url).unwrap();
    assert_eq!(&e.body[..], b"png-bytes", "内容不许动");
    let mut etag_seen = false;
    let mut new_at = 0u64;
    for (k, v) in e.headers {
        match k.as_str() {
            "etag" => {
                assert_eq!(v.to_str().unwrap(), "\"v7\"", "凭证头必须原样保留（下次续期还要用）");
                etag_seen = true;
            }
            s if s == STORED_AT => new_at = v.to_str().unwrap().parse().unwrap(),
            _ => {}
        }
    }
    assert!(etag_seen, "etag 必须还在");
    let now = crate::util::now_ms();
    assert!(
        (now as i64 - new_at as i64).abs() < 5000,
        "出生戳应更新到现在（保鲜期重新起算）"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
