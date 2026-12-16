// TEST_LOCK 跨 await 独占全局路由表/连接池（测试用 current_thread runtime）。
#![allow(clippy::await_holding_lock)]
use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn tmpdir() -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let d = std::env::temp_dir().join(format!("gitport_test_{}_{n}", std::process::id()));
    // 先删旧目录：防 pid 复用残留 routes.json 干扰测试。
    let _ = std::fs::remove_dir_all(&d);
    if let Err(e) = std::fs::create_dir_all(&d) {
        panic!("测试临时目录创建失败 {d:?}: {e}");
    }
    d
}

/// 当前路由键下的候选 IP 序列（便捷断言用）。
fn target_ips(host: &str) -> Vec<String> {
    route::dial_targets(host)
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.ip)
        .collect()
}

#[test]
fn bad_route_row_does_not_wipe_table() {
    // 单条写坏只丢那一条，其余节点原样保留；原文件先备份。
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    std::fs::write(
        dir.join("routes.json"),
        r#"{
  "ips": [
    {"ip": "1.2.3.4", "sni": "baidu.com", "hosts": ["github.com"]},
    {"ip": "999.9.9.9", "hosts": ["github.com"]},
    {"ip": "5.6.7.8", "hosts": []}
  ],
  "routes": [{"key": "github.com", "kind": "session"}]
}"#,
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let log: LogFn = Arc::new(move |m: &str| sink.lock().unwrap().push(m.to_string()));
    serial_load(&dir, Vec::new(), Some(log));

    let ips = target_ips("github.com");
    assert_eq!(
        ips,
        vec!["1.2.3.4".to_string()],
        "只读磁盘：坏行剔除，内置表不补边: {ips:?}"
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("ips[999.9.9.9] 丢弃")),
        "日志应指明坏的是哪条: {:?}",
        seen.lock().unwrap()
    );
    assert!(dir.join("routes.json.bak").exists(), "有行写坏应备份原文件");
    let b = std::fs::read_to_string(dir.join("routes.json")).unwrap();
    assert!(
        b.contains("1.2.3.4") && !b.contains("999.9.9.9"),
        "内容坏应写回清理后的表: {b}"
    );
}

/// 旧格式路由行按种子重建、原文件备份 .bak，不静默半重建。
#[test]
fn old_format_routes_rebuild_from_seeds() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    std::fs::write(
        dir.join("routes.json"),
        r#"{
  "routes": [
    {"match": "(.*\\.)?github\\.com", "pac": "github.com", "plans": [{"ip": "9.9.9.1", "sni": "baidu.com"}]}
  ]
}"#,
    )
    .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let log: LogFn = Arc::new(move |m: &str| sink.lock().unwrap().push(m.to_string()));
    serial_load(&dir, Vec::new(), Some(log));

    assert!(
        route::route_for("github.com").is_some(),
        "旧格式文件路由行按种子重建, github.com 照常可路由"
    );
    assert!(!target_ips("github.com").is_empty(), "种子 IP 边应就位");
    assert!(
        dir.join("routes.json.bak").exists(),
        "旧格式原文件应备份为 routes.json.bak"
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("无 ips 节点")),
        "日志应说清按种子重建: {:?}",
        seen.lock().unwrap()
    );
}

#[test]
fn former_direct_domains_now_pooled() {
    // 原直连域进池：受管且有路由 IP 边，不再直连。
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    serial_load(&dir, Vec::new(), None);
    for host in [
        "objects-origin.githubusercontent.com",
        "uploads.github.com",
        "viewscreen.githubusercontent.com",
        "api.mcp.github.com",
    ] {
        assert!(route::is_managed(host), "{host} 应进代理");
        assert!(!target_ips(host).is_empty(), "{host} 应有路由 IP 边");
    }
    assert!(route::is_managed("github.com"), "普通域名照常进代理");
}

#[test]
fn healthy_start_reads_disk_only() {
    // 读得到就只用磁盘表：内置表不补 IP/边，文件一个字节不动。
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    let raw = r#"{
  "ips": [{"ip": "9.9.9.9", "hosts": ["*.githubusercontent.com"]}],
  "routes": [{"key": "*.githubusercontent.com", "kind": "content"}]
}"#;
    std::fs::write(dir.join("routes.json"), raw).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let log: LogFn = Arc::new(move |m: &str| sink.lock().unwrap().push(m.to_string()));
    serial_load(&dir, Vec::new(), Some(log));
    assert_eq!(
        target_ips("raw.githubusercontent.com"),
        vec!["9.9.9.9".to_string()],
        "只用磁盘表，内置表不补边"
    );
    assert!(
        !seen.lock().unwrap().iter().any(|l| l.contains("重建")),
        "健康启动不该触发重建: {:?}",
        seen.lock().unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("routes.json")).unwrap(),
        raw,
        "健康启动零写盘"
    );
    assert!(!dir.join("routes.json.bak").exists(), "健康启动不留备份");
}

#[test]
fn unreadable_routes_triggers_rebuild_and_write() {
    // 读不到（文件缺失 / 内容写坏）→ 用内置表重建并写盘，坏文件留 .bak。
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    serial_load(&dir, Vec::new(), None);
    let first = std::fs::read_to_string(dir.join("routes.json")).unwrap();
    assert!(first.contains("\"ips\"") && first.contains("\"routes\""));
    assert!(!target_ips("github.com").is_empty(), "重建后应有路由");

    // 写坏内容再启动：备份 + 重建 + 写回。
    std::fs::write(dir.join("routes.json"), "{ 这不是 JSON").unwrap();
    serial_load(&dir, Vec::new(), None);
    assert_eq!(
        std::fs::read_to_string(dir.join("routes.json.bak")).unwrap(),
        "{ 这不是 JSON",
        "坏文件应留 .bak"
    );
    let rebuilt = std::fs::read_to_string(dir.join("routes.json")).unwrap();
    assert_eq!(rebuilt, first, "重建写盘结果应与种子一致");
    let (doc, _) = parse_routes_tolerant(&rebuilt, None).expect("写回的表应可解析");
    assert!(!doc.ips.is_empty() && !doc.content.is_empty());
}

#[test]
fn encode_routes_roundtrip() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let nodes: Vec<route::IpNode> = [
        r#"{"ip":"1.2.3.4","sni":"baidu.com","hosts":["github.com"]}"#,
        r#"{"ip":"5.6.7.8","sni":"baidu.com","hosts":["github.com"]}"#,
        r#"{"ip":"185.199.110.133","hosts":["*.githubusercontent.com"]}"#,
    ]
    .iter()
    .map(|j| {
        let spec: route::IpSpec = serde_json::from_str(j).unwrap();
        build_node(spec).unwrap()
    })
    .collect();
    route::install(nodes, seed_db().content);
    route::set_latency("1.2.3.4", 111);
    let b = encode_routes();
    // 镜像链不落盘：唯一来源是 settings.json 注册表；路由键与分类落在 routes 段。
    assert!(!b.contains("\"mirrors\""), "镜像链不再落盘: {b}");
    assert!(!b.contains("\"mirrors_big\""), "大文件链不再落盘: {b}");
    assert!(!b.contains("\"pac\""), "pac 不再落盘: {b}");
    // 节点字段分行：ip/hosts 各占一行（latency 有值才写），hosts 数组仍单行。
    assert_eq!(
        b.lines()
            .filter(|l| l.trim_start().starts_with("\"ip\":"))
            .count(),
        3,
        "ip 键每节点一行: {b}"
    );
    assert_eq!(
        b.lines()
            .filter(|l| l.trim_start().starts_with("\"hosts\":"))
            .count(),
        3,
        "hosts 键每节点一行: {b}"
    );
    assert!(
        b.contains("\"latency\": 111"),
        "测速值应以标量挂在节点条目里: {b}"
    );
    assert!(
        b.contains("\"hosts\": [\"github.com\"]"),
        "节点 hosts 数组必须单行: {b}"
    );
    let (doc, _) = parse_routes_tolerant(&b, None).expect("编码结果应可解析");
    assert_eq!(
        doc.ips
            .iter()
            .find(|s| s.ip == "1.2.3.4")
            .and_then(|s| s.latency),
        Some(111),
        "测速值应可回读"
    );
    let back: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert!(back.get("hosts").is_none(), "旧 hosts 段不落盘: {b}");
    let ips = back["ips"].as_array().expect("ips 应是数组");
    assert_eq!(ips.len(), 3);
    assert_eq!(ips[1]["ip"], "5.6.7.8");
    // 节点只剩 ip/hosts/latency 键。
    assert!(ips[0].get("sni").is_none() && ips[0].get("verify").is_none(), "{b}");
    // routes 段只记 content 名单：查到 = 内容域，查不到 = 会话域（行由 ips 段派生）。
    let routes = back["routes"].as_object().expect("routes 段应是对象");
    assert_eq!(routes.len(), 1, "只应剩 content 一组: {routes:?}");
    let content = routes
        .get("content")
        .and_then(|v| v.as_array())
        .expect("content 名单应是域名数组");
    assert!(
        content
            .iter()
            .any(|x| x.as_str().is_some_and(|s| s.starts_with("*.githubusercontent.com"))),
        "content 名单应原样保留内容通配规则(含括号排除): {routes:?}"
    );
    assert!(
        !b.contains("\"key\""),
        "旧 key/kind 数组写法不再落盘: {b}"
    );
    for k in routes.keys() {
        assert_eq!(
            b.lines()
                .filter(|l| l.trim_start().starts_with(&format!("\"{k}\"")))
                .count(),
            1,
            "分类 {k} 必须独占一行: {b}"
        );
    }
    assert_eq!(
        b.lines()
            .filter(|l| l.trim_start().starts_with("\"latency\":"))
            .count(),
        1,
        "latency 只挂有值的节点: {b}"
    );
}

#[test]
fn legacy_routes_array_still_readable() {
    // 旧数组格式照读，且健康启动不改写文件（老用户手改表不遭重建）。
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    let raw = r#"{"ips":[{"ip":"9.9.9.9","hosts":["github.com"]}],"routes":[{"key":"github.com","kind":"session"}]}"#;
    std::fs::write(dir.join("routes.json"), raw).unwrap();
    serial_load(&dir, Vec::new(), None);
    assert_eq!(
        target_ips("github.com"),
        vec!["9.9.9.9".to_string()],
        "旧格式应能装表"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("routes.json")).unwrap(),
        raw,
        "旧格式读得到就不写盘"
    );
}

#[test]
fn grouped_routes_format_readable_and_content_classed() {
    // content 名单标注内容域走竞速；未标注的会话域走串发。
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    let raw = r#"{
  "ips": [{"ip": "9.9.9.9", "hosts": ["github.com", "codeload.github.com"]}],
  "routes": {
    "content": ["codeload.github.com"]
  }
}"#;
    std::fs::write(dir.join("routes.json"), raw).unwrap();
    serial_load(&dir, Vec::new(), None);
    assert_eq!(
        target_ips("github.com"),
        vec!["9.9.9.9".to_string()],
        "分组格式应能装表"
    );
    assert_eq!(
        crate::robot::host_class("codeload.github.com"),
        crate::robot::HostClass::Race,
        "content 名单应落成竞速域"
    );
    assert_eq!(
        crate::robot::host_class("api.github.com"),
        crate::robot::HostClass::Session,
        "未标注的落成会话域"
    );
}

#[test]
fn cursor_park_is_memory_only_and_freezes_order() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    serial_load(&dir, Vec::new(), None);
    let row = route::route_for("github.com").expect("github.com 应有路由");
    let key = row.key.clone();
    let base = target_ips("github.com");
    assert!(base.len() >= 3, "初始表过小: {}", base.len());
    let head_before = base[0].clone();
    let target = base[2].clone();
    assert_ne!(head_before, target, "测试前提: 目标条目不在表头");
    let file_before = std::fs::read_to_string(dir.join("routes.json")).unwrap();
    cursor_note("github.com", &target, true);
    // 表序冻结:成功驻留只动内存游标,不动物理顺序、不触发写盘
    assert_eq!(target_ips("github.com")[0], head_before, "表序冻结");
    assert_eq!(
        std::fs::read_to_string(dir.join("routes.json")).unwrap(),
        file_before,
        "游标驻留零写盘"
    );
    assert_eq!(
        crate::robot::hands::cursor_of(&key).as_deref(),
        Some(target.as_str()),
        "游标应驻留 target"
    );
}

#[test]
fn cursor_cleared_on_failure_then_park_on_success() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    serial_load(&dir, Vec::new(), None);
    let row = route::route_for("github.com").expect("github.com 应有路由");
    let key = row.key.clone();
    let base = target_ips("github.com");
    assert!(base.len() >= 6, "初始表过小: {}", base.len());
    let head = base[0].clone();
    let next = base[1].clone();

    // 先驻留 head、并给它一条非零延迟，才能看出失败时是否被清 0。
    cursor_note("github.com", &head, true);
    route::set_latency(&head, 500);
    assert_eq!(
        crate::robot::hands::cursor_of(&key).as_deref(),
        Some(head.as_str()),
        "前提: 游标驻留 head"
    );

    // 失败:游标清空(空串)+该 IP 延迟清 0 沉底，而不是填下一个候选。
    cursor_note("github.com", &head, false);
    assert_eq!(
        crate::robot::hands::cursor_of(&key).as_deref(),
        Some(""),
        "失败后游标应清空(空串), 下次按延迟重选"
    );
    let latency = route::dial_targets("github.com")
        .unwrap()
        .into_iter()
        .find(|n| n.ip == head)
        .unwrap()
        .latency;
    assert_eq!(latency, 0, "失败 IP 延迟应清 0 沉底");

    // 成功:记号驻留;表序全程未变
    cursor_note("github.com", &next, true);
    assert_eq!(crate::robot::hands::cursor_of(&key).as_deref(), Some(next.as_str()));
    let now = target_ips("github.com");
    assert!(
        now.iter().zip(base.iter()).all(|(a, b)| a == b),
        "表序应冻结(游标不重排)"
    );
}

/// 内容域竞速选路，游标无人读：成功不落游标。
#[test]
fn content_host_success_never_parks_cursor() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    serial_load(&dir, Vec::new(), None);
    let host = "raw.githubusercontent.com";
    let ip = target_ips(host)[0].clone();
    let key = route::route_for(host)
        .expect("内容域应有路由")
        .key
        .clone();
    cursor_note(host, &ip, true);
    assert_eq!(
        crate::robot::hands::cursor_of(&key),
        None,
        "内容域成功不该落游标(竞速选路无人读)"
    );
}

/// 串发重试：TCP 拒→沿圈到活条→驻留。
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn serial_dial_rotates_on_failure_and_parks_on_success() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // 只有 127.0.0.2 在监听；127.0.0.1 的同端口连接会被立刻拒绝。
    let Ok(ln) = tokio::net::TcpListener::bind("127.0.0.2:0").await else {
        eprintln!("跳过: 本机绑不了 127.0.0.2(回环 /8 行为不同), 串发实测留给真机");
        return;
    };
    let port = ln.local_addr().unwrap().port();
    crate::robot::hands::set_dial_port(port);
    let dir = tmpdir();
    crate::settings::save_worker_mirrors(Vec::new());
    std::fs::write(
        dir.join("routes.json"),
        r#"{
  "ips": [
    {"ip": "127.0.0.1", "hosts": ["github.com"]},
    {"ip": "127.0.0.2", "hosts": ["github.com"]}
  ],
  "routes": [{"key": "github.com", "kind": "session"}]
}"#,
    )
    .unwrap();
    serial_load(&dir, Vec::new(), None);

    let (conn, ip) = crate::robot::serial_dial_skip(
        crate::robot::DialSkip {
            host: "github.com",
            tls_handshake: false,
            proto: crate::robot::DialProto::H2,
        },
        None,
    )
    .await
    .expect("第二个候选能拨通");
    drop(conn);
    assert_eq!(ip, "127.0.0.2", "被拒的候选应垫底, 活着的那条胜出");
    assert_eq!(
        crate::robot::hands::cursor_of("github.com").as_deref(),
        Some("127.0.0.2"),
        "成功必须驻留记号(下次从它起步)"
    );

    // 第二次：从驻留记号起步，直接拿 127.0.0.2（不再先撞被拒的那条）。
    let (conn, ip) = crate::robot::serial_dial_skip(
        crate::robot::DialSkip {
            host: "github.com",
            tls_handshake: false,
            proto: crate::robot::DialProto::H2,
        },
        None,
    )
    .await
    .expect("驻留后应直接命中");
    drop(conn);
    assert_eq!(ip, "127.0.0.2");
    crate::robot::hands::set_dial_port(0); // 复位，别影响别的测试
}

/// h1 串发拨号不进池：H1 腿走完整串发路径（死端口必败），池条目数必须纹丝不动。
#[tokio::test]
async fn h1_dial_never_touches_pool() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    crate::robot::hands::set_dial_port(9); // discard 端口，本机连接必拒
    let dir = tmpdir();
    std::fs::write(
        dir.join("routes.json"),
        r#"{
  "ips": [{"ip": "127.0.0.1", "hosts": ["github.com"]}],
  "routes": [{"key": "github.com", "kind": "session"}]
}"#,
    )
    .unwrap();
    serial_load(&dir, Vec::new(), None);

    let pool_count = || {
        crate::pool::ledger::conn_pool()
            .lock()
            .unwrap()
            .len()
    };
    let before = pool_count();
    let r = crate::robot::serial_dial_skip(
        crate::robot::DialSkip {
            host: "github.com",
            tls_handshake: true,
            proto: crate::robot::DialProto::H1,
        },
        None,
    )
    .await;
    assert!(r.is_err(), "死端口必败");
    assert_eq!(pool_count(), before, "h1 拨号不许在池里留痕");
    crate::robot::hands::set_dial_port(0); // 复位，别影响别的测试
}

/// h1 不读认领表：IP 被认领也照常真拨（哨兵 ERR_ALL_CLAIMED 只服务 h2 池去重）。
#[tokio::test]
async fn h1_dial_ignores_dial_claims() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    crate::robot::hands::set_dial_port(9); // discard 端口，本机连接必拒
    let dir = tmpdir();
    std::fs::write(
        dir.join("routes.json"),
        r#"{
  "ips": [{"ip": "127.0.0.1", "hosts": ["github.com"]}],
  "routes": [{"key": "github.com", "kind": "session"}]
}"#,
    )
    .unwrap();
    serial_load(&dir, Vec::new(), None);

    assert!(crate::robot::hands::claim_dial("127.0.0.1"), "先占住唯一候选");
    let r = crate::robot::serial_dial_skip(
        crate::robot::DialSkip {
            host: "github.com",
            tls_handshake: true,
            proto: crate::robot::DialProto::H1,
        },
        None,
    )
    .await;
    crate::robot::hands::release_dial("127.0.0.1"); // 清理，别漏给别的测试
    let e = r.err().expect("死端口必败");
    assert!(!e.contains("认领"), "h1 不读认领表，不许拿到哨兵: {e}");
    assert!(e.contains("全灭"), "应是真拨号错误: {e}");
    crate::robot::hands::set_dial_port(0); // 复位，别影响别的测试
}

/// 种子表为二部图格式，新装直接可用。
#[test]
fn seeds_are_new_routes_format() {
    let seeds = seed_db();
    assert!(
        route::route_count() >= 10 || !seeds.ips.is_empty(),
        "种子节点不能为空"
    );
    let github_nodes: Vec<&route::IpSpec> = seeds
        .ips
        .iter()
        .filter(|n| n.hosts.iter().any(|h| h == "github.com"))
        .collect();
    assert!(!github_nodes.is_empty(), "主站种子 IP 不能为空");
    for spec in &seeds.ips {
        assert!(
            spec.ip.split('.').count() == 4
                && spec
                    .ip
                    .split('.')
                    .all(|s| s.parse::<u32>().map(|v| v <= 255).unwrap_or(false)),
            "种子每条 ip 都必须是单个点分地址: {}",
            spec.ip
        );
    }
    // 路由键与分类来自 seeds.json 的 routes 段，每行合法由 route::tests::route_table_rows_all_valid 钉住。
}

/// 种子/运行表一 IP 一节点；codeload 单独成行，只挂实测能出 zip 的 IP。
#[test]
fn codeload_route_isolated_to_verified_ips() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let seeds = seed_db();
    assert!(
        seeds.ips.iter().all(|n| !n.ip.contains('-')),
        "种子表不许再用范围 IP，一个字典只放一个 IP"
    );
    let verified = ["20.27.177.114", "20.205.243.165"];
    let declared: Vec<&str> = seeds
        .ips
        .iter()
        .filter(|n| n.hosts.iter().any(|h| h == "codeload.github.com"))
        .map(|n| n.ip.as_str())
        .collect();
    assert_eq!(declared.len(), 2, "codeload 只该挂两个实测可用的 IP");
    assert!(verified.iter().all(|ip| declared.contains(ip)));

    // 加载路径要自己补出 codeload 行，别退回 github.com 整组 IP；空目录与 dist 现有表都验。
    let mut dirs = vec![tmpdir()];
    if let Ok(raw) = std::fs::read_to_string("dist/routes.json") {
        let d = tmpdir();
        std::fs::write(d.join("routes.json"), raw).unwrap();
        dirs.push(d);
    }
    for dir in &dirs {
        serial_load(dir, Vec::new(), None);
        let hit = route::route_for("codeload.github.com").expect("codeload 应在表内");
        assert_eq!(
            hit.key, "codeload.github.com",
            "必须命中自己的行，不能蹭 github.com 裸键"
        );
        let targets = route::dial_targets("codeload.github.com").expect("应有候选");
        assert!(
            targets.iter().all(|t| verified.contains(&t.ip.as_str())),
            "codeload 候选混进了不对口 IP: {:?}",
            targets.iter().map(|t| &t.ip).collect::<Vec<_>>()
        );
    }
}

/// 镜像链不落盘回写：落盘只有 ips + routes；全程纯函数不碰磁盘。
#[test]
fn mirror_chains_no_disk_write() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let raw = r#"{
  "ips": [],
  "mirrors_small": {
    "raw.githubusercontent.com": ["https://a.example.com"],
    "media.githubusercontent.com": ["https://vid.example.com", "https://vid2.example.com"]
  }
}"#;
    let (doc, salvaged) = parse_routes_tolerant(raw, None).expect("v2 表必须能解析");
    assert!(!salvaged);
    assert!(doc.ips.is_empty());

    // 落盘不回写镜像：镜像只活在 settings 注册表。
    install_seed_routes();
    let encoded = encode_routes();
    assert!(
        !encoded.contains("mirrors_small"),
        "镜像不再回写落盘: {encoded}"
    );
    assert!(
        !encoded.contains("mirrors_big"),
        "大文件链不再回写落盘: {encoded}"
    );
}
