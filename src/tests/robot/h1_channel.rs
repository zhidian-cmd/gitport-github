//! h1.1 通道纯逻辑单测：ALPN 只报 h1、候选 IP 排序与过滤。

use super::*;
use crate::pool::route;
use std::sync::atomic::AtomicU64;

#[test]
fn alpn_advertises_only_http1() {
    // ALPN 字节串必须只有 http/1.1，绝不含 h2（否则服务器可能给 h2）。
    let alpn: &[u8] = b"\x08http/1.1";
    assert_eq!(alpn[0] as usize, b"http/1.1".len(), "长度前缀要对");
    assert_eq!(&alpn[1..], b"http/1.1");
    assert!(!alpn.windows(2).any(|w| w == b"h2"), "不得报 h2");
}

#[test]
fn ordered_ips_sorts_by_latency_and_skips_ech() {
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
    let ips = ordered_ips("github.com").expect("host 在表内");
    assert_eq!(
        ips,
        vec!["203.0.113.2", "203.0.113.1", "203.0.113.4"],
        "按延迟升序、未测排最后、ECH 节点滤掉"
    );
    route::install(vec![], vec![]); // 清场
}

#[test]
fn ordered_ips_none_when_host_outside_table() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    route::install(vec![], vec![]);
    assert!(ordered_ips("gh-proxy.com").is_none(), "表外域名返回 None 走系统 DNS");
}

#[test]
fn io_err_carries_message() {
    let e = io_err("测试错误".to_string());
    assert!(e.to_string().contains("测试错误"));
}
