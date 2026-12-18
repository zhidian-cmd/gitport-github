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
    super::index::init_test(&dir);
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
    let (hit, ts) = take("https://x/a.js").expect("入库应命中");
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, &b"body-a"[..]);
    assert!(hit.hdrs.iter().any(|p| p[0] == "content-type"));
    assert_ne!(ts, 0, "时间戳（文件修改时间）应随命中传出（供取判过期）");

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

/// 夹层分流：assets/ 大夹下三域名子夹，worker 路径从首页 keep 里拆出来，其余 github.com 路径仍是首页。
#[test]
fn shelf_split_by_host_and_path() {
    assert_eq!(shelf_of("github.githubassets.com", "/assets/x.js"), "assets/githubassets");
    assert_eq!(shelf_of("viewscreen.githubusercontent.com", "/static/a.js"), "assets/viewscreen");
    assert_eq!(shelf_of("github.com", "/assets-cdn/worker/chunk.js"), "assets/github");
    assert_eq!(shelf_of("github.com", "/assets-cdn/worker/chunk.js?v=1"), "assets/github");
    assert_eq!(shelf_of("github.com", "/"), "keep");
    assert_eq!(shelf_of("github.com", "/features"), "keep");
    assert_eq!(shelf_of("avatars.githubusercontent.com", "/u/1"), "images");
    // githubassets 的媒体后缀落 images（图库待遇），js 仍落 assets/githubassets。
    assert_eq!(shelf_of("github.githubassets.com", "/assets/mona.gif"), "images");
    assert_eq!(shelf_of("github.githubassets.com", "/assets/logo.svg?v=1"), "images");
    assert_eq!(shelf_of("github.githubassets.com", "/assets/app.js"), "assets/githubassets");
}

/// githubassets 的图片按 Media 行：过类型门入库（gif 不再被拒）、命中即刷新时间戳、永不核对。
#[test]
fn githubassets_media_is_immutable_in_gallery() {
    let (dir, _g) = own_dir("gmedia");
    let gif = "https://github.githubassets.com/assets/mona-loading-default-c3c7aad1282f.gif";
    let gif_hdrs = vec![vec!["content-type".to_string(), "image/gif".to_string()]];
    // 图片过门入库（旧的资产类型门会拒收 image/gif）。
    let _ = put(gif, "github.githubassets.com", 200, &gif_hdrs, b"gif-body");
    let (hit, _) = take(gif).expect("githubassets 的 gif 应入库命中");
    assert_eq!(hit.body, &b"gif-body"[..]);

    let kind_media = super::kind("github.githubassets.com", "/assets/mona.gif");
    assert!(matches!(kind_media, Some(super::Kind::Media)), "图片必须走 Media 行（图库待遇、永不失效）");
    let kind_js = super::kind("github.githubassets.com", "/assets/app.js");
    assert!(matches!(kind_js, Some(super::Kind::Assets)), "js 仍走 Assets 分片行");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 主站 worker 按资产待遇：js 过类型门入库可命中，text/html 被类型门拒收；非 worker 的 github.com 路径（首页）不过门。
#[test]
fn worker_is_treated_as_assets() {
    let (dir, _g) = own_dir("worker");
    let js = "https://github.com/assets-cdn/worker/chunk-11852-a1b2c3d4.js";
    let _ = put(js, "github.com", 200, &js_hdrs(), b"worker-js");
    let (hit, _) = take(js).expect("worker 的 js 应入库命中");
    assert_eq!(hit.body, &b"worker-js"[..]);

    let html = "https://github.com/assets-cdn/worker/page";
    let _ = put(html, "github.com", 200, &html_hdrs(), b"<html/>");
    assert!(take(html).is_none(), "worker 的 text/html 200 是错误页，类型门必须拒收");

    let kind_assets = super::kind("github.com", "/assets-cdn/worker/chunk.js");
    assert!(matches!(kind_assets, Some(super::Kind::Assets)), "worker 行必须走 Assets 分片拉法");
    let kind_home = super::kind("github.com", "/");
    assert!(matches!(kind_home, Some(super::Kind::Home)), "首页仍走 Home 随请求行");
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
    // 索引登记 victim → 该文件名，取时才能走到键校验并自愈。
    super::index::put(victim, "images", crate::util::stable_hash16(victim), crate::util::now_ms());
    assert!(take(victim).is_none(), "键不符必须当 miss");
    assert!(!path.exists(), "坏条目应被删（自愈）");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 超量淘汰（事件驱动）：存入库后台账超限当场删——按时间戳从旧到新、删到留余量。
#[test]
fn lru_eviction_keeps_recent() {
    let (dir, _g) = own_dir("lru");
    STORE_CAP_OVERRIDE.store(3_000, Ordering::Relaxed);
    let _ = put("https://x/old.js", "github.githubassets.com", 200, &js_hdrs(), &[b'a'; 1_000]);
    backdate(&dir, "https://x/old.js"); // 保证 oldest 地位（mtime 分辨率足够但仍钉死）
    let _ = put("https://x/mid.js", "github.githubassets.com", 200, &js_hdrs(), &[b'b'; 1_000]);
    let _ = put("https://x/new.js", "github.githubassets.com", 200, &js_hdrs(), &[b'c'; 1_000]); // 越界：put 内当场唤起淘汰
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

/// 摸新钉子：取命中永不碰时间戳，只有管 304 确认"没失效"后 touch 刷到现在。
#[test]
fn touch_refreshes_mtime() {
    let (dir, _g) = own_dir("touch");
    let _ = put("https://x/t.js", "github.githubassets.com", 200, &js_hdrs(), b"t");
    backdate(&dir, "https://x/t.js");
    let path = dir.join(crate::util::stable_hash16("https://x/t.js"));
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    take("https://x/t.js").expect("应命中");
    let untouched = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(untouched, before, "取命中不许碰时间戳（刷新只在管 304 后）");
    touch("https://x/t.js", "github.githubassets.com");
    let after = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(after >= untouched, "管确认没失效后必须把时间戳刷到现在");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 过期判定钉子：图库统一 24 小时、首页 7 天；时间戳读不到（0）保守按不过期。
#[test]
fn ttl_boundaries() {
    let min = 60 * 1000u64;
    let day = 24 * 60 * min;
    // 图库统一 24h。
    assert!(!is_expired("avatars.githubusercontent.com", 1, 1 + 23 * 60 * min), "头像 23h 不过期");
    assert!(is_expired("avatars.githubusercontent.com", 1, 1 + day + 1), "头像超 24h 过期");
    assert!(is_expired("raw.githubusercontent.com", 1, 1 + day + 1), "raw 也统一 24h");
    // 首页 7 天。
    assert!(!is_expired("github.com", 1, 1 + 7 * day - min), "首页 7 天内不过期");
    assert!(is_expired("github.com", 1, 1 + 7 * day + 1), "首页超 7 天过期");
    assert!(!is_expired("avatars.githubusercontent.com", 0, u64::MAX), "无时间戳不过期");
}

/// take 级时间戳钉子：命中返回条目文件 mtime 供调用方判过期；过期条目照样交旧（先顶上）。
#[test]
fn take_returns_file_timestamp_and_serves_stale() {
    let (dir, _g) = own_dir("ttl");
    let url = "https://avatars.githubusercontent.com/u/1?s=40&v=4";
    let name = crate::util::stable_hash16(url);
    let path = dir.join(&name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&path, entry::encode(url, &js_hdrs(), b"img")).unwrap();
    // 索引时间戳拨旧 25h（头像保鲜期 24h，已过期）。
    let stale_ms = crate::util::now_ms().saturating_sub(25 * 3600 * 1000);
    super::index::put(url, "images", name, stale_ms);
    let (hit, ts) = take(url).expect("过期条目照样交旧（先顶上）");
    assert_eq!(hit.body, &b"img"[..]);
    let ts_ms = ts as i64;
    assert!((ts_ms - stale_ms as i64).abs() < 5000, "返回的时间戳应等于索引时间戳");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- 续期钉子 ----------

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

/// 正文编码识别：四档压缩各归各位，其余（含 identity/bogus）当明文。
#[test]
fn body_encoding_maps_four_codecs() {
    assert_eq!(super::body_encoding("gzip"), "gzip");
    assert_eq!(super::body_encoding("BR"), "br");
    assert_eq!(super::body_encoding(" zstd "), "zstd");
    assert_eq!(super::body_encoding("Deflate"), "deflate");
    assert_eq!(super::body_encoding("identity"), "identity");
    assert_eq!(super::body_encoding("bogus"), "identity");
}
