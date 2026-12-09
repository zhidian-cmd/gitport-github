//! 聚合解析纯逻辑测试：两路结果组装不互相连累，ECH 错误说人话。

use super::{pack, Resolved};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fn addr(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, last)), 443)
}

/// ECH 失败不连累 IP：IP 照给，ECH 带错误文案。
#[test]
fn ech_failure_keeps_ips() {
    let r = pack(
        vec![addr(1), addr(2)],
        Err(std::io::Error::other("DoH 全灭")),
    );
    assert_eq!(r.ips, vec![addr(1), addr(2)], "ECH 挂了 IP 不能丢");
    assert!(r.ech.unwrap_err().contains("DoH 全灭"), "错误文案要留住");
}

/// ECH 成功与 IP 并存；IP 空集也如实带回（不造假）。
#[test]
fn ech_success_and_empty_ips() {
    let r = pack(vec![], Ok(b"cfg".to_vec()));
    assert!(r.ips.is_empty(), "IP 空就是空");
    assert_eq!(r.ech.unwrap(), b"cfg");
}

/// Resolved 两字段独立可读：类型层面确认没有把 ECH 错误吞进 IP。
#[test]
fn resolved_fields_are_independent() {
    let r: Resolved = pack(vec![addr(9)], Ok(vec![1, 2, 3]));
    let _ips: &[SocketAddr] = &r.ips;
    assert!(r.ech.is_ok());
}
