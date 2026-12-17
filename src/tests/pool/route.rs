use super::*;

/// 造节点：只装注入的节点（行 = 注入 hosts ∪ content 名单）；要种子全集用 install_seed_routes()。
fn install_nodes(jsons: &[&str]) {
    let nodes: Vec<IpNode> = jsons
        .iter()
        .map(|j| {
            let spec: IpSpec = serde_json::from_str(j).expect("节点应可解析");
            crate::robot::route_store::build_node(spec).expect("节点应可编译")
        })
        .collect();
    install(nodes, crate::robot::route_store::seed_db().content);
}

/// 种子 content 名单必须能通过键校验（防手滑写坏种子静默丢行）。
#[test]
fn route_table_rows_all_valid() {
    let keys = crate::robot::route_store::seed_db().content;
    let rows: Vec<RouteRow> = keys.iter().filter_map(|k| RouteRow::new(k, true).ok()).collect();
    assert_eq!(rows.len(), keys.len(), "种子 content 名单有写坏的");
    assert_eq!(
        keys,
        [
            "*.githubusercontent.com(camo,cloud-camo,copilot-proxy,experiments,github,github-production-user-asset-6210df1e,notebooks,objects-origin,render,viewscreen)",
            "*.githubassets.com",
            "githubassets.com",
            "*.pximg.net",
            "codeload.github.com"
        ]
    );
}

/// content 里的通配行必须在节点 hosts 有声明，否则子域命中后拨号空（githubassets 裸奔根因）。
#[test]
fn content_wildcard_must_have_node_declaration() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // 节点同时声明裸键 + 通配：裸域与子域都要能拨出 IP。
    install_nodes(&[
        r#"{"ip":"9.9.9.9","hosts":["githubassets.com","*.githubassets.com"]}"#,
    ]);
    let naked = dial_targets("githubassets.com").expect("裸域应命中");
    let sub = dial_targets("github.githubassets.com").expect("子域应命中通配行");
    assert_eq!(naked[0].ip, "9.9.9.9", "裸域必须有出口");
    assert_eq!(sub[0].ip, "9.9.9.9", "子域命中通配行也必须有出口");
    assert!(!sub.is_empty(), "通配行拨号不能为空(否则 CSS 资源拉不下来)");
}

/// 括号排除把专属子域让给精确行：api 落到自己那条，不再靠最长键裁决。
#[test]
fn wildcard_exclusion_lets_detail_win() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    install_nodes(&[
        r#"{"ip":"2.2.2.2","hosts":["github.com","*.github.com(api)"]}"#,
        r#"{"ip":"1.1.1.1","hosts":["api.github.com"]}"#,
    ]);
    assert_eq!(
        dial_targets("api.github.com").expect("精确键应命中")[0].ip,
        "1.1.1.1",
        "通配括号排除 api，只剩精确行命中"
    );
    assert_eq!(
        dial_targets("www.github.com").expect("通配兜底")[0].ip,
        "2.2.2.2"
    );
    assert_eq!(
        dial_targets("github.com").expect("裸域命中")[0].ip,
        "2.2.2.2"
    );
    // 裸键只认自己，不再向下覆盖子域。
    assert!(route_for("github.com").is_some());
}


/// 裸键只认自己、`*.` 只认子域：两者各管一层，不再靠裁决分胜负。
#[test]
fn star_row_wins_subdomains_on_tie() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    install_nodes(&[
        r#"{"ip":"2.2.2.2","hosts":["github.com"]}"#,
        r#"{"ip":"1.1.1.1","hosts":["*.github.com"]}"#,
    ]);
    assert_eq!(
        dial_targets("maintainers.github.com").expect("子域应命中")[0].ip,
        "1.1.1.1",
        "子域只命中 *.，裸键不罩子域"
    );
    assert_eq!(
        dial_targets("github.com").expect("裸域应命中")[0].ip,
        "2.2.2.2"
    );
}

/// 裸键只认自己；`*.` 认任意级子域、不认裸域。
#[test]
fn key_covers_self_and_subdomains() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    assert!(route_for("github.com").is_some(), "裸域");
    assert!(route_for("www.github.com").is_some(), "一级子域");
    assert!(route_for("a.b.github.com").is_some(), "多级子域");
    assert!(route_for("xgithub.com").is_none(), "前缀相同但不是子域");
    assert!(route_for("github.com.evil.tld").is_none(), "不得当前缀");
    assert!(
        route_for("avatars.githubusercontent.com").is_some(),
        "*. 认子域"
    );
    assert!(
        route_for("githubusercontent.com").is_none(),
        "*. 不认裸域——和 (.*\\.) 语义一致"
    );
}

/// 明细行压过父域通配：资产域/渲染族脱离内容竞速池，其余子域照常内容域。
#[test]
fn detail_key_beats_parent_wildcard() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    assert!(
        !is_content("objects-origin.githubusercontent.com"),
        "资产域明细行压过内容通配"
    );
    assert!(
        !is_content("github-production-user-asset-6210df1e.githubusercontent.com"),
        "渲染族明细行压过内容通配"
    );
    assert!(is_content("avatars.githubusercontent.com"), "其余仍内容域");
    assert!(is_managed("objects-origin.githubusercontent.com"));
    assert!(is_managed("avatars.githubusercontent.com"));
}

/// 括号排除：通配覆盖子域，但括号里点名的子域不算内容域、也不被该通配拨号兜住。
#[test]
fn wildcard_exclusion_keeps_detail_rows_session() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    install_nodes(&[
        r#"{"ip":"9.9.9.9","hosts":["*.githubusercontent.com(viewscreen,copilot-*)"]}"#,
        r#"{"ip":"1.1.1.1","hosts":["viewscreen.githubusercontent.com"]}"#,
    ]);
    // 通配本身仍是内容域，未点名的子域被它覆盖。
    assert!(is_content("avatars.githubusercontent.com"));
    // 点名排除的子域：通配不认，落到自己的显式行（会话域）。
    assert!(!is_content("viewscreen.githubusercontent.com"));
    assert_eq!(
        dial_targets("viewscreen.githubusercontent.com").expect("应有显式行")[0].ip,
        "1.1.1.1"
    );
    // `copilot-*` 后缀通配：copilot-proxy 命中排除，落到通配自己的 IP（此处无显式行）。
    assert!(!is_content("copilot-proxy.githubusercontent.com"));
    // 未被排除的兄弟子域照旧内容域。
    assert!(is_content("objects.githubusercontent.com"));
}

/// 域名与 key 大小写不敏感。
#[test]
fn host_and_key_case_insensitive() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    assert!(route_for("api.GITHUB.com").is_some());
    assert!(route_for("GitHub.COM").is_some());
}

/// 分类硬编码在路由表：内容族/渲染族/资产域各有其类，代码不推断。
#[test]
fn classification_is_hardcoded() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    assert!(is_content("a.githubusercontent.com"));
    assert!(is_content("githubassets.com"));
    assert!(!is_content("docs.github.com"), "docs 家族压过 session 通配");
    assert!(is_managed("docs.github.com"));
}

/// PAC 名单：全部路由行走代理。
#[test]
fn pac_lists_proxy_only() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    let proxy = pac_lists();
    assert!(
        proxy.contains(&"githubusercontent.com".to_string()),
        "裸键进代理名单: {proxy:?}"
    );
    assert!(proxy.contains(&"github.com".to_string()));
}

/// 游标键只跟串发域一一对应：内容域/下载域不记游标。
#[test]
fn cursor_keys_follow_routes() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    let keys = cursor_keys();
    assert!(
        !keys.contains(&"codeload.github.com".to_string()),
        "codeload 已归入内容域，竞速选路不占游标键: {keys:?}"
    );
    assert!(
        keys.contains(&"docs.github.com".to_string()),
        "Fastly 边缘族占键"
    );
    assert!(
        !keys.contains(&"*.githubusercontent.com".to_string()),
        "内容域竞速选路, 游标无人读, 不占键位"
    );
    assert!(!keys.contains(&"githubassets.com".to_string()));
}

/// 坏键在校验期就拒绝：空、缺域名、通配不在开头、带协议/路径。
#[test]
fn invalid_rows_are_rejected() {
    let bad = |key: &str| RouteRow::new(key, false).is_err();
    assert!(bad(""), "空键");
    assert!(bad("example"), "没有点，不像域名");
    assert!(bad("https://x.com"), "带协议");
    assert!(bad("x.com/path"), "带路径");
    assert!(bad("a.*.com"), "星号只能在开头");
    assert!(bad("*."), "缺域名");
    assert!(!bad("x.com"), "正常键必须接受");
    assert!(!bad("*.x.com"), "子域键必须接受");
}

/// 拨号实测回流：测速直写覆盖；表外 IP no-op。
#[test]
fn latency_note_and_sink_semantics() {
    let _g = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    install(vec![crate::pool::build_node(
        serde_json::from_str::<IpSpec>(
            r#"{"ip":"9.9.9.9","hosts":["github.com"]}"#,
        )
        .unwrap(),
    )
    .unwrap()], crate::robot::route_store::seed_db().content);
    set_latency("9.9.9.9", 800);
    set_latency("9.9.9.9", 200);
    let lat = |ip: &str| {
        probe_targets()
            .iter()
            .find(|t| t.ip == ip)
            .map(|t| t.latency)
            .unwrap_or(0)
    };
    assert_eq!(lat("9.9.9.9"), 200, "测速直写：后一次覆盖前一次");
    set_latency("8.8.8.8", 0);
    assert_eq!(lat("8.8.8.8"), 0, "表外 IP no-op 不炸");
    install(vec![], Vec::new()); // 清场
}

/// build_node：范围/非法写法拒绝。
#[test]
fn build_node_rejects_non_single_ip() {
    let spec = |ip: &str| serde_json::from_str::<IpSpec>(&format!(r#"{{"ip":"{ip}","hosts":["github.com"]}}"#)).unwrap();
    assert!(crate::pool::build_node(spec("1.2.3.4")).is_ok(), "单点分地址应通过");
    assert!(crate::pool::build_node(spec("1.2.3.9-7")).is_err(), "范围段拒绝");
    assert!(crate::pool::build_node(spec("1.2.3.0-999")).is_err(), "超 255 拒绝");
    assert!(crate::pool::build_node(spec("999.1.1.1")).is_err(), "段越界拒绝");
}

/// dial_targets：按路由键汇边、去重。
#[test]
fn dial_targets_dedup() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    install_nodes(&[
        r#"{"ip":"1.1.1.1","hosts":["github.com"]}"#,
        r#"{"ip":"1.1.1.1","hosts":["github.com"]}"#,
        r#"{"ip":"2.2.2.2","hosts":["github.com"]}"#,
    ]);
    let t = dial_targets("github.com").expect("应命中");
    assert_eq!(t.len(), 2, "同 IP 去重");
    assert_eq!(t[0].ip, "1.1.1.1");
    assert_eq!(t[1].ip, "2.2.2.2");
}

/// 表外域名 → None（在表内恒有候选，无冷却过滤）。
#[test]
fn dial_targets_none_for_offtable_host() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    install_nodes(&[r#"{"ip":"1.1.1.1","hosts":["github.com"]}"#]);
    assert!(dial_targets("github.com").is_some(), "在表内应有候选");
    assert!(dial_targets("other.example").is_none(), "表外 = None");
}

/// 渲染族六域必须拨 k8s 边缘，不得落 Fastly 池。
#[test]
fn render_family_dials_k8s_edge_not_fastly() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    const FAMILY: [&str; 6] = [
        "notebooks.githubusercontent.com",
        "render.githubusercontent.com",
        "cloud-camo.githubusercontent.com",
        "github-production-user-asset-6210df1e.githubusercontent.com",
        "experiments.githubusercontent.com",
        "github.githubusercontent.com",
    ];
    for h in FAMILY {
        let row = route_for(h).expect("渲染族应有显式行");
        assert!(!row.content, "{h} 脱离内容竞速池");
        let targets = dial_targets(h).expect("渲染族应有拨号边");
        assert!(!targets.is_empty(), "{h} 拨号边不应为空");
        for t in &targets {
            assert!(
                t.ip.starts_with("140.82."),
                "{h} 应拨 k8s 边缘, 实际拨 {}",
                t.ip
            );
        }
    }
    // 对照组：Fastly 族原样不动，不得混入 k8s 边。
    for h in [
        "raw.githubusercontent.com",
        "avatars.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ] {
        let targets = dial_targets(h).expect("Fastly 族应有拨号边");
        assert!(
            targets.iter().any(|t| t.ip.starts_with("185.199.")),
            "{h} 应仍走 Fastly 池"
        );
        assert!(
            targets.iter().all(|t| !t.ip.starts_with("140.82.")),
            "{h} 不得混入 k8s 边"
        );
    }
    // viewscreen/objects-origin 仍拨 k8s 边。
    for h in [
        "viewscreen.githubusercontent.com",
        "objects-origin.githubusercontent.com",
    ] {
        let targets = dial_targets(h).expect("既有渲染域应有拨号边");
        assert!(
            targets.iter().any(|t| t.ip.starts_with("140.82.")),
            "{h} 应仍拨 k8s 边缘"
        );
    }
}

/// ech 标志全链路：JSON → 节点 → 拨号候选；回写不吞标志；空值归 None。
#[test]
fn ech_flag_flows_to_targets_and_survives_save() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    install_nodes(&[
        r#"{"ip":"172.64.145.17","hosts":["www.pixiv.net"],"ech":"CloudFlare-ECH.com","latency":120}"#,
        r#"{"ip":"104.18.42.239","hosts":["www.pixiv.net"],"ech":""}"#,
        r#"{"ip":"3.3.3.3","hosts":["www.pixiv.net"]}"#,
    ]);
    let targets = dial_targets("www.pixiv.net").expect("应命中");
    assert_eq!(targets.len(), 3);
    assert_eq!(
        targets.iter().find(|t| t.ip == "172.64.145.17").unwrap().ech,
        Some("cloudflare-ech.com".into()),
        "ech 标志应到候选且归一小写"
    );
    assert_eq!(
        targets.iter().find(|t| t.ip == "104.18.42.239").unwrap().ech,
        None,
        "空 ech 归 None"
    );
    assert_eq!(
        targets.iter().find(|t| t.ip == "3.3.3.3").unwrap().ech,
        None,
        "缺 ech 键归 None"
    );
    // 回写：ech 键保留（空值节点不写键）。
    let saved = crate::robot::route_store::encode_routes();
    assert!(saved.contains("\"ech\": \"cloudflare-ech.com\""), "回写应带 ech 键: {saved}");
    assert!(!saved.contains("\"ech\": \"\""), "空 ech 不应写盘: {saved}");
}
