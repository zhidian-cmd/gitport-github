//! 账本纯逻辑单测：来源/通道登记、空闲挑选、存活判断。

use super::*;

#[test]
fn channel_registration_and_id_bump() {
    let mut src = Source::new("gh-proxy.org".to_string(), "https://gh-proxy.org/x".to_string());
    src.add_channel(0, "1.2.3.4".to_string(), 500, 20);
    assert_eq!(src.channels.len(), 1);
    assert_eq!(src.next_id, 1, "0 号之后 next_id 从 1 起");
    src.add_channel(1, "1.2.3.4".to_string(), 480, 10);
    assert_eq!(src.next_id, 2);
}

#[test]
fn idle_channel_picks_non_busy() {
    let mut src = Source::new("h".to_string(), "u".to_string());
    src.add_channel(0, "1.1.1.1".to_string(), 100, 0);
    src.add_channel(1, "1.1.1.1".to_string(), 100, 0);
    // 0 号置忙碌，空闲应挑到 1 号。
    src.channels.get_mut(&0).unwrap().state = State::Busy;
    assert_eq!(src.idle_channel(), Some(1));
}

#[test]
fn dead_only_source_has_no_alive() {
    let mut src = Source::new("h".to_string(), "u".to_string());
    src.add_channel(0, "1.1.1.1".to_string(), 100, 0);
    src.channels.get_mut(&0).unwrap().state = State::Dead;
    assert!(!src.has_alive(), "全死后来源无活通道");
}

#[test]
fn registry_insert_and_lookup() {
    let mut reg = Registry::default();
    reg.insert(Source::new("a".to_string(), "ua".to_string()));
    reg.insert(Source::new("b".to_string(), "ub".to_string()));
    assert_eq!(reg.len(), 2);
    assert!(reg.source("a").is_some());
    assert!(reg.source("z").is_none());
}
