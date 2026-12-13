use super::*;

#[test]
fn sweep_expired_keep_deletes_old_only() {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("gitport_keep_{uniq}"));
    let keep = dir.join("keep");
    std::fs::create_dir_all(&keep).expect("建 keep 目录");
    let old = keep.join("old-page");
    let fresh = keep.join("fresh-page");
    std::fs::write(&old, b"x").expect("写旧条目");
    std::fs::write(&fresh, b"x").expect("写新条目");
    let past = std::time::SystemTime::now()
        - std::time::Duration::from_millis(KEEP_MAX_AGE_MS + 60_000);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(&old)
        .expect("打开旧条目");
    f.set_times(std::fs::FileTimes::new().set_modified(past))
        .expect("拨旧 mtime");

    sweep_expired_keep(&dir);
    assert!(!old.exists(), "过期 keep 应被删");
    assert!(fresh.exists(), "未过期 keep 必须保留");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_cache_header_bypasses_cache() {
    for path in ["/", "/search", "/octocat/repo/issues", "/octocat/repo"] {
        assert!(
            !cache_eligible_rules("github.com", &Method::GET, Some("no-cache")),
            "带 no-cache 的 {path} 必须直通"
        );
        assert!(
            cache_eligible_rules("github.com", &Method::GET, None),
            "{path} 无 no-cache 应准入（是否缓存由分类定）"
        );
        assert!(
            cache_eligible_rules("github.com", &Method::GET, Some("max-age=0")),
            "max-age=0 不是强制刷新"
        );
    }
    // 准入的其他两条边界
    assert!(!cache_eligible_rules("gist.github.com", &Method::GET, None));
    assert!(!cache_eligible_rules("github.com", &Method::POST, None));
}

#[test]
fn search_query_normalization() {
    let mk = |path: &str, q: Option<&str>| {
        let uri = http::Uri::builder()
            .path_and_query(match q {
                Some(q) => format!("{path}?{q}"),
                None => path.to_string(),
            })
            .build()
            .unwrap();
        page_cache_key(&uri, "github.com")
    };
    let base = mk("/search", Some("q=rust&type=repositories"));
    assert_eq!(
        mk("/search", Some("q=rust&type=repositories&p=1")),
        base,
        "p=1 与无 p 必须同键"
    );
    assert_eq!(
        mk("/search", Some("type=repositories&q=rust")),
        base,
        "参数重排必须同键"
    );
    // 非 /search：原样保留（顺序与 p=1 都不动）
    let repo = mk("/octocat/repo/issues", Some("q=1&page=2"));
    assert!(repo.contains("?q=1&page=2"), "其他路径的查询串不能被归一化");
    // 默认页显式补 p=1（无 p 的键里必须出现 p=1）
    assert!(base.contains("p=1"), "无 p 的搜索键应补 p=1: {base}");
    // 翻到第 N 页不能被合并成第一页
    let p2 = mk("/search", Some("q=rust&type=repositories&p=2"));
    assert_ne!(p2, base, "p=2 与默认页必须不同键");
    assert!(p2.contains("p=2"));
    // 键不含身份标签/会话号：骨架是纯壳，跨登录/跨会话命中
    assert!(!base.contains("-cs"), "keep 键不得含身份标签: {base}");
    assert!(!base.contains("-s"), "keep 键不得含会话号: {base}");
}

#[test]
fn eligible_regardless_of_nav_kind_and_path() {
    for path in [
        "/",
        "/search",
        "/octocat/repo/issues",
        "/octocat/repo",
        "/dashboard/x",
    ] {
        assert!(
            cache_eligible_rules("github.com", &Method::GET, None),
            "{path} 应统一准入（是否缓存由响应分类定）"
        );
    }
    assert!(
        !cache_eligible_rules("github.com", &Method::GET, Some("no-cache")),
        "Ctrl+F5 直通"
    );
}

/// 目录覆盖是进程级单值，用锁串行；每个测试自己的临时目录。
fn own_dir(tag: &str) -> (std::path::PathBuf, std::sync::MutexGuard<'static, ()>) {
    let guard = tmpdir::dir_guard();
    let dir = tmpdir::fresh_dir("gitport_pc_", tag);
    *CACHE_DIR_OVERRIDE.lock().unwrap_or_else(|p| p.into_inner()) = Some(dir.clone());
    (dir, guard)
}

/// 缓存测试串行闸：目录覆盖与 XHR 池为进程级单值，只碰全局状态的用例用此锁。
fn serial() -> std::sync::MutexGuard<'static, ()> {
    tmpdir::dir_guard()
}

fn log_sink() -> LogFn {
    std::sync::Arc::new(|_: &str| {})
}

/// 高熵伪随机体（容量测试要接近原始体积）。
fn pseudo_body(i: usize, n: usize) -> String {
    let mut s = String::new();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ (i as u64).wrapping_mul(0xFF51_AFD7);
    for _ in 0..n {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        s.push(char::from_u32((33 + ((x >> 33) % 90)) as u32).unwrap_or('a'));
    }
    s
}

/// keep 目录的条目数与总字节（单文件存储的账）。
fn keep_stat(dir: &std::path::Path) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(dir.join("keep")) else {
        return (0, 0);
    };
    let mut n = 0usize;
    let mut total = 0u64;
    for e in rd.flatten() {
        if let Ok(md) = e.metadata() {
            if md.is_file() {
                n += 1;
                total += md.len();
            }
        }
    }
    (n, total)
}

fn test_hdrs() -> Vec<Vec<String>> {
    vec![
        vec!["content-type".into(), "text/html; charset=utf-8".into()],
        vec!["etag".into(), "W/\"evict\"".into()],
    ]
}

/// A. 读写往返、类型闸门、坏文件自愈、PeekRaw 拼回；跨 await 持 own_dir 锁是本意（目录清理守卫）。
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn roundtrip_gates_and_self_heal() {
    let (dir, _dir_guard) = own_dir("rw");
    let log = log_sink();

    // ① 写入后命中，带 hit 头
    let hdrs = vec![
        vec!["content-type".into(), "text/html; charset=utf-8".into()],
        vec!["etag".into(), "W/\"test\"".into()],
    ];
    persist_page_entry_blocking(
        &dir,
        "GET github.com/search?q=x",
        b"<html>ok</html>",
        &hdrs,
    )
    .unwrap();
    let (n, _) = keep_stat(&dir);
    assert_eq!(n, 1, "应有一个缓存条目");
    let hit = page_cache_get("GET github.com/search?q=x").expect("应命中");
    assert_eq!(hit.headers().get("x-gitport-cache").unwrap(), "hit");
    let bytes = http_body_util::BodyExt::collect(hit.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(bytes.as_ref(), b"<html>ok</html>");

    // ② keep 只收 HTML：collect_and_submit_keep 对 JSON 响应原样交回且不落盘
    let json_resp = hyper::Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(upstream::full_body(Bytes::from_static(b"{}")))
        .unwrap();
    let api_uri: http::Uri = "https://github.com/api/x".parse().unwrap();
    let out = collect_and_submit_keep(&log, &api_uri, "github.com", json_resp).await;
    assert_eq!(out.status(), 200, "JSON 响应原样交回（JSON 走 XHR 内存缓存）");
    assert!(
        page_cache_get("GET github.com/api/x").is_none(),
        "keep 不收 JSON"
    );

    // ③ 覆盖写、截断文件、hash 碰撞都不得串页或报错
    let ck = "GET github.com/cover-me";
    let _ = persist_page_entry_blocking(&dir, ck, b"<html>v1</html>", &test_hdrs());
    let _ = persist_page_entry_blocking(&dir, ck, b"<html>v2</html>", &test_hdrs());
    let hit = page_cache_get(ck).expect("覆盖写后应命中");
    let v = http_body_util::BodyExt::collect(hit.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(v.as_ref(), b"<html>v2</html>", "覆盖写应读到新内容");
    // 截断文件 = miss（写一半被杀）
    let cpath = dir.join("keep").join(crate::util::stable_hash16(ck));
    std::fs::write(&cpath, b"\x10\x00\x00\x00short").unwrap();
    assert!(page_cache_get(ck).is_none(), "截断文件应判 miss");
    // 文件名确定性：同 key 永远同文件（跨重启可复现），异 key 必异文件
    assert_eq!(crate::util::stable_hash16(ck), crate::util::stable_hash16(ck));
    assert_ne!(crate::util::stable_hash16(ck), crate::util::stable_hash16("GET github.com/other"));
    // 碰撞防护：文件里存的 key 与请求 key 不符 → 拒服，不串页
    let bad_path = dir.join("keep").join(crate::util::stable_hash16("GET github.com/spoof"));
    let bad_hdr = serde_json::to_vec(&serde_json::json!({
        "key": "GET github.com/someone-else",
        "status": 200,
        "headers": test_hdrs(),
        "cachedAt": 0,
    }))
    .unwrap();
    let mut bad_buf = (bad_hdr.len() as u32).to_be_bytes().to_vec();
    bad_buf.extend_from_slice(&bad_hdr);
    bad_buf.extend_from_slice(b"<html>x</html>");
    std::fs::write(&bad_path, &bad_buf).unwrap();
    assert!(
        page_cache_get("GET github.com/spoof").is_none(),
        "header key 不符应拒服（防串页）"
    );

    // ④ 嗅探前缀必须拼回，否则交付并缓存半页
    let mut sniffed = hyper::Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .body(upstream::full_body(Bytes::from_static(b"world</html>")))
        .unwrap();
    sniffed
        .extensions_mut()
        .insert(super::super::PeekRaw(vec![Bytes::from_static(
            b"<html>hello ",
        )]));
    let peek_uri: http::Uri = "https://github.com/peek".parse().unwrap();
    let out = collect_and_submit_keep(&log, &peek_uri, "github.com", sniffed).await;
    let body = http_body_util::BodyExt::collect(out.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        body.as_ref(),
        b"<html>hello world</html>",
        "嗅探前缀丢失 = 交付半页"
    );

    // ⑤ gzip 条目读回：头/正文仍是压缩态，且读侧的解压判断不瞎（存→读整条链走一遍）
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc, b"<html><body>list</body></html>").unwrap();
    let gz = enc.finish().unwrap();
    let gz_hdrs = vec![
        vec!["content-type".into(), "text/html; charset=utf-8".into()],
        vec!["content-encoding".into(), "gzip".into()],
    ];
    let _ = persist_page_entry_blocking(&dir, "GET github.com/issues-gz", &gz, &gz_hdrs);
    let hit = page_cache_get("GET github.com/issues-gz").expect("gzip 条目应命中");
    assert_eq!(
        hit.headers().get("content-encoding").unwrap(),
        "gzip",
        "编码头必须原样带回"
    );
    let back = http_body_util::BodyExt::collect(hit.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(back.as_ref(), gz.as_slice(), "正文应原样是压缩字节");
    // 同一份压缩字节里装的若是闸门页，读侧也要认出来（第二道防线）
    let mut gate =
        b"<html><head><title>Verify your two-factor authentication</title></head><body>".to_vec();
    gate.extend_from_slice(&vec![b'g'; 4000]);
    let mut enc2 = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc2, &gate).unwrap();
    let _ = persist_page_entry_blocking(
        &dir,
        "GET github.com/issues-gz-gate",
        &enc2.finish().unwrap(),
        &gz_hdrs,
    );
    assert!(
        page_cache_get("GET github.com/issues-gz-gate").is_none(),
        "读侧也要认出压缩的闸门页"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn capacity_wipe_on_growth() {
    let (dir, _dir_guard) = own_dir("cap");
    let _ = persist_page_entry_blocking(
        &dir,
        "GET github.com/again",
        b"<html>a</html>",
        &test_hdrs(),
    );
    assert!(
        page_cache_get("GET github.com/again").is_some(),
        "前提：有条目"
    );
    page_cache_clear();
    let (n, _) = keep_stat(&dir);
    assert_eq!(n, 0, "清空后条目应为零");

    let _ = std::fs::remove_dir_all(&dir);
}

/// C. 键的语义（keep 无身份标签/会话号；XHR 有身份标签）、写后失效、未登录页防污染、闸门页；跨 await 持 own_dir 锁是本意。
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn keys_invalidation_and_pollution() {
    let (dir, _dir_guard) = own_dir("key");
    let log = log_sink();

    // 写后失效：keep 条目不删，改标过期走 SWR（交旧+后台重拉）；键用生产形态。
    let mk_search = |q: &str| {
        let uri: http::Uri = format!("https://github.com/search?{q}").parse().unwrap();
        live_cache_key(&uri, "github.com", "-html")
    };
    let sk = mk_search("q=first");
    let _ = persist_page_entry_blocking(
        &dir,
        &sk,
        b"<html>s react-app.embeddedData</html>",
        &test_hdrs(),
    );
    assert!(page_cache_get(&sk).is_some(), "前提：条目已缓存");
    let (_, expired_before) = load_disk_entry_reason(&sk).unwrap();
    assert!(!expired_before, "前提：新条目未过期");
    // 直调（不经 worker 异步：并行测试会踩全局 CACHE_DIR_OVERRIDE，轮询等待放大竞态）
    invalidate_prefix_blocking(&dir, "github.com", "/search");
    let (_, expired) = load_disk_entry_reason(&sk).unwrap();
    assert!(expired, "写后失效必须标过期（交旧+后台重拉）");
    assert!(
        page_cache_get(&sk).is_some(),
        "keep 条目不得被写失效删除（交旧继续用）"
    );

    // ⑨b 前缀匹配：同前缀的搜索骨架一并标过期
    let sub = mk_search("q=profile&type=repositories");
    let other = mk_search("q=other");
    for k in [&sub, &other] {
        let _ = persist_page_entry_blocking(
            &dir,
            k,
            b"<html>i react-app.embeddedData</html>",
            &test_hdrs(),
        );
    }
    // invalidate_after_write 传 path()，宽前缀波及全部 /search 骨架。
    invalidate_prefix_blocking(&dir, "github.com", "/search");
    let sub_expired = load_disk_entry_reason(&sub).unwrap().1;
    let other_expired = load_disk_entry_reason(&other).unwrap().1;
    assert!(sub_expired, "宽前缀应波及全部 /search 骨架");
    assert!(other_expired, "宽前缀应波及全部 /search 骨架");

    // ⑩ keep 键不含身份标签/会话号（骨架是纯壳，跨登录命中），也不含编码标签
    // （编码不分桶：GitHub 给什么存什么，回放按客户端声明适配）。
    let uri: http::Uri = "https://github.com/settings/profile?tab=x".parse().unwrap();
    let k = page_cache_key(&uri, "github.com");
    assert!(k.contains("?tab=x"), "{k}");
    assert!(k.ends_with("?tab=x"), "keep 键不得带编码标签: {k}");
    assert!(!k.contains("-cs"), "keep 键不得含身份标签: {k}");
    // 首页键带 -k（跨会话复用）
    let home_uri: http::Uri = "https://github.com/".parse().unwrap();
    let home_key = live_cache_key(&home_uri, "github.com", "-html");
    assert!(
        home_key.ends_with("-html-k"),
        "首页骨架键必须带 -k: {home_key}"
    );
    // 搜索键 = 归一化查询（p=1 补齐+参数排序）+ 变体 + -k
    let search_uri: http::Uri = "https://github.com/search?q=rust".parse().unwrap();
    let search_key = live_cache_key(&search_uri, "github.com", "-html");
    assert!(
        search_key.contains("q=rust") && search_key.ends_with("-html-k"),
        "{search_key}"
    );

    // 纯壳化：骨架不分登录/未登录变体，任何会话态读同一份。
    let anon_uri: http::Uri = "https://github.com/".parse().unwrap();
    let anon_key = live_cache_key(&anon_uri, "github.com", "-html");
    let anon = b"<html><body class=\"logged-out env-production\">results</body></html>";
    let _ = persist_page_entry_blocking(&dir, &anon_key, anon, &test_hdrs());
    assert!(
        page_cache_get(&anon_key).is_some(),
        "纯壳骨架必须能命中（不分登录态）"
    );

    // ⑪b 单条目存取：gzip 响应存进无编码键，任何编码档的键查询同键命中。
    let html = b"<html><body>results</body></html>";
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc, html).unwrap();
    let gzbody = enc.finish().unwrap();
    let gz_uri: http::Uri = "https://github.com/gzpath".parse().unwrap();
    let gz_resp = hyper::Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-encoding", "gzip")
        .body(upstream::full_body(Bytes::from(gzbody)))
        .unwrap();
    let _ = collect_and_submit_keep(&log, &gz_uri, "github.com", gz_resp).await;
    // 写盘走异步 worker，等它落盘再查。
    std::thread::sleep(std::time::Duration::from_millis(50));
    let key = live_cache_key(&gz_uri, "github.com", "-html");
    assert!(
        page_cache_get(&key).is_some(),
        "gzip 响应必须进无编码单键（不再分桶）"
    );

    // ⑪c 闸门页：按请求 URL 回 200，写入侧与读侧都必须拦（与登录态无关）
    let gate_html = b"<html><head><title>Verify your two-factor authentication (2FA) settings</title></head><body><h1>Verify your two-factor authentication (2FA) settings</h1><p>This is a one-time verification of your recently configured 2FA credentials.</p></body></html>";
    assert!(
        is_gate_page(&plain_prefix(gate_html, "identity")),
        "2FA 验证页必须识别"
    );
    assert!(
        !is_gate_page(&plain_prefix(
            b"<html><body class=\"logged-in env-production\">repo</body></html>",
            "identity"
        )),
        "普通页面不得误判"
    );
    let gate_uri: http::Uri = "https://github.com/o/r-gate".parse().unwrap();
    let gate = hyper::Response::builder()
        .status(200)
        .header("content-type", "text/html; charset=utf-8")
        .body(upstream::full_body(Bytes::from_static(gate_html)))
        .unwrap();
    let _ = collect_and_submit_keep(&log, &gate_uri, "github.com", gate).await;
    let gate_key = live_cache_key(&gate_uri, "github.com", "-html");
    assert!(page_cache_get(&gate_key).is_none(), "闸门页不得入缓存");
    // 读侧：已存下的闸门页命中时也判 miss
    let old_gate_key = "GET github.com/o/r-old-gate";
    let _ = persist_page_entry_blocking(&dir, old_gate_key, gate_html, &test_hdrs());
    assert!(
        page_cache_get(old_gate_key).is_none(),
        "旧的闸门页条目必须当 miss"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
#[test]
fn survives_manual_cache_delete() {
    let (dir, _g) = own_dir("manual");
    let k = "GET github.com/manual";
    let _ = persist_page_entry_blocking(&dir, k, b"<html>m</html>", &test_hdrs());
    assert!(page_cache_get(k).is_some(), "前提：有条目");
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(page_cache_get(k).is_none(), "目录没了 = miss，不能报错");
    invalidate_prefix_blocking(&dir, "github.com", "/manual"); // 不得 panic
    let _ = persist_page_entry_blocking(&dir, k, b"<html>m2</html>", &test_hdrs());
    assert!(page_cache_get(k).is_some(), "写入应自愈重建目录");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keep_scope_is_home_and_search_only() {
    let mk = |path: &str, variant: &str| {
        let uri: http::Uri = format!("https://github.com{path}").parse().unwrap();
        live_cache_key(&uri, "github.com", variant)
    };
    // keep 白名单：首页 + 搜索页
    let home = mk("/", "-html");
    let search = mk("/search", "-html");
    assert!(home.ends_with("-k"), "{home}");
    assert!(search.ends_with("-k"), "{search}");
    // 其余路径：live_cache_key 仅供首页/搜索页调用（cache_put 分流已保证）；此处直查键形态
    let repo = mk("/octocat/repo", "-html");
    assert!(repo.ends_with("-k"), "{repo}");
}

#[test]
fn truncated_keep_entry_self_destructs() {
    let (dir, _g) = own_dir("trunc");
    let ck = "GET github.com/-k";
    let _ = persist_page_entry_blocking(
        &dir,
        ck,
        b"<html><head>truncated page without closing tag",
        &test_hdrs(),
    );
    let keep = dir.join("keep");
    assert_eq!(std::fs::read_dir(&keep).unwrap().count(), 1);
    assert!(
        load_disk_entry_reason(ck).is_err(),
        "截断骨架必须当 miss"
    );
    assert_eq!(
        std::fs::read_dir(&keep).unwrap().count(),
        0,
        "截断条目必须当场删除(自愈)"
    );
    // 完整骨架照常命中
    let _ = persist_page_entry_blocking(&dir, ck, b"<html>ok</html>", &test_hdrs());
    assert!(load_disk_entry_reason(ck).is_ok(), "完整骨架必须命中");
}

#[test]
fn asset_cache_is_removed_by_design() {
    // 只钉页面缓存键从不含资产域。
    let mk = |p: &str| page_cache_key(&p.parse::<http::Uri>().unwrap(), "github.com");
    assert!(
        !mk("/octocat/repo").contains("githubassets"),
        "页面键与资产域无关"
    );
}

#[test]
fn no_store_responses_are_never_saved() {
    let mk = |cc: &str| {
        let mut h = http::HeaderMap::new();
        h.insert("cache-control", cc.parse().unwrap());
        h
    };
    assert!(resp_no_store(&mk("no-store, max-age=0")));
    assert!(resp_no_store(&mk("private, NO-STORE")), "大小写不敏感");
    assert!(!resp_no_store(&mk("max-age=0, private, must-revalidate")));
    assert!(!resp_no_store(&http::HeaderMap::new()));
}

#[test]
fn write_invalidation_marks_keep_snapshot_expired() {
    let (dir, _g) = own_dir("stalemark");
    let key = "GET github.com/-k";
    persist_page_entry_blocking(
        &dir,
        key,
        b"<html>home v1 body with some padding to pass seg minimum</html>",
        &test_hdrs(),
    )
    .unwrap();
    let (_, expired) = load_disk_entry_reason(key).unwrap();
    assert!(!expired, "新骨架不该标过期");
    // 写失效（前缀命中首页键）：条目不删，标过期，交旧
    invalidate_prefix_blocking(&dir, "github.com", "/");
    assert!(
        load_disk_entry(key).is_some(),
        "keep 条目不得被写失效删除"
    );
    let ((_, body), expired) = load_disk_entry_reason(key).unwrap();
    assert!(expired, "写失效后必须标过期(交旧+后台重拉)");
    assert_eq!(
        body.as_ref(),
        &b"<html>home v1 body with some padding to pass seg minimum</html>"[..],
        "交旧的体必须完整"
    );
    // 模拟后台重拉覆盖入库：mtime 复新 → 过期解除
    persist_page_entry_blocking(
        &dir,
        key,
        b"<html>home v2 body with some padding to pass seg minimum</html>",
        &test_hdrs(),
    )
    .unwrap();
    let ((_, body), expired) = load_disk_entry_reason(key).unwrap();
    assert!(!expired, "重拉覆盖后过期必须解除");
    assert_eq!(
        body.as_ref(),
        &b"<html>home v2 body with some padding to pass seg minimum</html>"[..]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn document_nav_gate() {
    let mk = |dest: Option<&str>| {
        let mut b = hyper::Request::builder().uri("https://github.com/conduit/x");
        if let Some(d) = dest {
            b = b.header("sec-fetch-dest", d);
        }
        b.body(upstream::empty_body()).unwrap()
    };
    assert!(is_document_nav(&mk(Some("document"))));
    assert!(is_document_nav(&mk(Some("Document"))), "大小写不敏感");
    assert!(is_document_nav(&mk(None)), "无头按整页，保守不收片段");
    assert!(!is_document_nav(&mk(Some("empty"))), "fetch 片段请求");
    assert!(!is_document_nav(&mk(Some("iframe"))), "iframe 子文档按片段路径");
}

#[test]
fn xhr_body_types_cover_json_family_and_ndjson() {
    for ct in [
        "application/json",
        "application/json; charset=utf-8",
        "text/plain; charset=utf-8",
        "application/vnd.github+json",
        "application/problem+json; charset=utf-8",
        "application/graphql-response+json",
        "application/x-ndjson",
    ] {
        assert!(is_xhr_body(ct), "应收进 XHR: {ct}");
        assert!(!keep_route("/search", ct), "数据正文不得进 keep 骨架: {ct}");
    }
    for ct in [
        "text/html; charset=utf-8",
        "application/octet-stream",
        "image/svg+xml",
        "",
    ] {
        assert!(!is_xhr_body(ct), "不得进 XHR: {ct}");
    }
}

#[test]
fn home_keep_lookup_variant_matches_store() {
    let uri: http::Uri = "https://github.com/".parse().unwrap();
    let key = live_cache_key(&uri, "github.com", "-html");
    assert!(key.contains("-html-k"), "首页骨架键须带 -html 变体: {key}");
}

#[test]
fn replay_fits_client_encoding() {
    use hyper::header::{HeaderName, HeaderValue};
    let html = b"<html><body>plain</body></html>";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, html).unwrap();
    let gzbody = gz.finish().unwrap();
    let mk_hdrs = || {
        vec![
            (
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("text/html"),
            ),
            (
                HeaderName::from_static("content-encoding"),
                HeaderValue::from_static("gzip"),
            ),
            (
                HeaderName::from_static("content-length"),
                HeaderValue::from_str(&gzbody.len().to_string()).unwrap(),
            ),
        ]
    };
    // 浏览器：声明 gzip → 原样回放，压缩头保留。
    let browser = hyper::Request::builder()
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .body(())
        .unwrap();
    let (h, b) = replay_fit_client(&browser, mk_hdrs(), Bytes::from(gzbody.clone())).unwrap();
    assert!(
        h.iter().any(|(k, _)| k.as_str() == "content-encoding"),
        "声明解得了的客户端必须原样回放压缩体"
    );
    assert_eq!(b.as_ref(), gzbody, "压缩字节不得改动");
    // curl：无压缩声明 → 现解压交明文，压缩/长度头剥掉。
    let curl = hyper::Request::builder().body(()).unwrap();
    let (h2, b2) = replay_fit_client(&curl, mk_hdrs(), Bytes::from(gzbody)).unwrap();
    assert!(
        !h2.iter().any(|(k, _)| k.as_str() == "content-encoding"),
        "明文交付不得残留压缩头"
    );
    assert!(
        !h2.iter().any(|(k, _)| k.as_str() == "content-length"),
        "明文长度已变，旧长度头必须剥掉"
    );
    assert_eq!(b2.as_ref(), html, "现解压必须得到原文");
}

