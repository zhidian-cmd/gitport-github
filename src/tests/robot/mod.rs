//! 机器人车间测试：类别判定与单通道文案。

use super::{host_class, single_channel_reason, Breaker, dial_order, HostClass};

/// 单通道日志须区分「串发规则」与「候选不足」。
#[test]
fn single_channel_reason_separates_rule_from_shortage() {
    let rule = single_channel_reason(HostClass::Session);
    assert!(rule.contains("单通道"), "串发单通道要说清");
    assert!(rule.contains("不开第二条"), "规则单通道要说清是不开，不是没得开");

    let short = single_channel_reason(HostClass::Content);
    assert!(short.contains("候选"), "候选不足单独说");
    assert!(!short.contains("单通道串发"), "候选不足不许冒充串发规则");

    assert_ne!(rule, short, "两种原因不能印成同一句话");
}

/// host 三分类：内容域/下载域竞速；会话域单通道串发。
#[test]
fn host_classes_split_content_session_and_download() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = std::env::temp_dir().join("gitport_host_class_seed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    crate::pool::serial_load(&dir, Vec::new(), None);

    assert_eq!(host_class("github.com"), HostClass::Session);
    assert_eq!(
        host_class("api.github.com"),
        HostClass::Session,
        "api 也是会话域"
    );
    // 只主站族标 session；githubassets 归内容域。
    assert_eq!(host_class("githubassets.com"), HostClass::Content);
    assert_eq!(host_class("github.githubassets.com"), HostClass::Content);
    assert_eq!(host_class("github.io"), HostClass::Session);
    assert_eq!(host_class("githubapp.com"), HostClass::Session);

    assert_eq!(host_class("raw.githubusercontent.com"), HostClass::Content);
    assert_eq!(
        host_class("avatars.githubusercontent.com"),
        HostClass::Content
    );

    // 下载域：下载门截走，总机回退按内容域对待。
    assert_eq!(host_class("codeload.github.com"), HostClass::Download);
    assert_eq!(
        host_class("objects.githubusercontent.com"),
        HostClass::Download
    );
    assert_eq!(
        host_class("release-assets.githubusercontent.com"),
        HostClass::Download
    );
    assert_eq!(
        host_class("user-images.githubusercontent.com"),
        HostClass::Download,
        "媒体 CDN 明细键压过 content 通配"
    );
    assert_eq!(host_class("media.githubusercontent.com"), HostClass::Download);
    // 只去 Fastly 边缘的子域（清单见 docs/CONFIG.md）。
    for h in [
        "docs.github.com",
        "support.github.com",
        "resources.github.com",
        "desktop.github.com",
        "pages.github.com",
        "skills.github.com",
        "archiveprogram.github.com",
        "socialimpact.github.com",
        "raw.github.com",
        "agent.github.com",
        "uploads.github.com",
        "api.mcp.github.com",
    ] {
        assert_eq!(host_class(h), HostClass::Session, "{h} 应归串发域");
    }
    // raw.github.com 归串发域，raw.githubusercontent.com 归内容域。
    assert_eq!(host_class("raw.githubusercontent.com"), HostClass::Content);
}

/// 熔断：过期条目惰性清除；活条目保留。
#[test]
fn breaker_expired_entry_lazily_removed() {
    // ttl=0：open 必须判 false 并惰性清除过期条目。
    let b = Breaker::new(0);
    b.set("expired.example");
    assert!(!b.open("expired.example"), "过期条目不得判熔断中");
    assert!(b.lock().is_empty(), "过期条目应被惰性清除");
    let live = Breaker::new(600);
    live.set("live.example");
    assert!(live.open("live.example"));
    assert!(
        live.lock().contains_key("live.example"),
        "活条目应保留在表里"
    );
    live.clear("live.example");
    assert!(!live.open("live.example"));
}

/// 拨号顺序：游标 IP 优先；其余按实测延迟升序；未测的垫底并保持表序。
#[test]
fn dial_order_cursor_first_then_latency_asc() {
    let _guard = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let mk = |ip: &str, latency: u64| crate::pool::route::NodeIp {
        ip: ip.into(),
        latency,
        ech: None,
    };
    let circle = vec![
        mk("1.1.1.1", 0),
        mk("2.2.2.2", 300),
        mk("3.3.3.3", 200),
        mk("4.4.4.4", 100),
    ];
    assert_eq!(dial_order(&circle, Some("1.1.1.1")), vec![0, 3, 2, 1]);
    assert_eq!(dial_order(&circle, None), vec![3, 2, 1, 0]);
    assert_eq!(dial_order(&circle, Some("3.3.3.3")), vec![2, 3, 1, 0]);
}
