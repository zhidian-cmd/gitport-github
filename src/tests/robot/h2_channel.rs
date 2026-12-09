//! h2 通道纯逻辑单测：候选 IP 排序与过滤。
//! （ALPN 不再单独压——吃 hands 上下文默认，协商核对在拨号路径 require_h2，
//! 无纯逻辑可测，旧 h1 专属的 ALPN 字面量测试随之删除。）

use super::*;
use crate::pool::route;
use std::sync::atomic::AtomicU64;

#[test]
fn candidate_ips_sorts_by_latency_and_skips_ech() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    hands::clear_cursors();
    let mk = |ip: &str, lat: u64, ech: Option<&str>| route::IpNode {
        raw: ip.into(),
        ips: vec![ip.into()],
        hosts: vec!["github.com".into()],
        latency: AtomicU64::new(lat),
        ech: ech.map(|e| e.into()),
    };
    // 用 RFC5737 测试网段，避开其他测试的死亡冷却。
    route::install(
        vec![
            mk("203.0.113.1", 553, None),
            mk("203.0.113.2", 191, None),
            mk("203.0.113.3", 100, Some("ech.example")), // ECH 应被滤掉
            mk("203.0.113.4", 0, None),                  // 未测延迟排最后
        ],
        vec![],
    );
    let ips = candidate_ips("github.com").expect("host 在表内");
    assert_eq!(
        ips,
        vec!["203.0.113.2", "203.0.113.1", "203.0.113.4"],
        "按延迟升序、未测排最后、ECH 节点滤掉"
    );
    route::install(vec![], vec![]); // 清场
}

#[test]
fn candidate_ips_none_when_host_outside_table() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    route::install(vec![], vec![]);
    assert!(
        candidate_ips("gh-proxy.com").is_none(),
        "表外域名返回 None 走系统 DNS"
    );
}
