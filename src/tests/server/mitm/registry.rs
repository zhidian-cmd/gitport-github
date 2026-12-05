//! 注册表单测：首片判定 / 总长登记与补记 / 竞速状态 / 快照。
//! 全局表共享，URL 全部带唯一前缀防串扰。
use crate::server::mitm::download::registry;

fn unique(url: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    format!("registry-test-{}/{url}", N.fetch_add(1, Ordering::Relaxed))
}

/// 首片返回 true，同 URL 后续片返回 false；不同 URL 各自独立。
#[test]
fn first_slice_true_then_false() {
    let a = unique("asset.zip");
    let b = unique("asset.zip");
    assert!(registry::register(&a, Some(1000)), "首片必须报 true");
    assert!(!registry::register(&a, None), "同 URL 第二片必须报 false");
    assert!(registry::register(&b, None), "另一 URL 的首片照样 true");
}

/// 总长：首片记上就不再覆盖；首片未知、后续片可补。
#[test]
fn total_remembered_and_backfilled() {
    let a = unique("known.bin");
    let b = unique("late.bin");
    registry::register(&a, Some(2048));
    registry::register(&a, Some(9999)); // 晚到的重复值不得覆盖
    assert_eq!(registry::total_of(&a), Some(2048));

    registry::register(&b, None);
    assert_eq!(registry::total_of(&b), None, "首片未知时保持 None");
    registry::note_total(&b, 4096);
    assert_eq!(registry::total_of(&b), Some(4096), "后续片可补记");
    registry::note_total(&b, 8192);
    assert_eq!(registry::total_of(&b), Some(4096), "已有值不覆盖");
}

/// 竞速状态：标记前 false，标记后 true。
#[test]
fn raced_flag_flips_once() {
    let a = unique("race.bin");
    registry::register(&a, None);
    assert!(!registry::raced(&a));
    registry::mark_raced(&a);
    assert!(registry::raced(&a));
}

/// 快照：能看见登记项与总长（全局可读）。
#[test]
fn snapshot_sees_entries() {
    let a = unique("snap.bin");
    registry::register(&a, Some(777));
    let hit = registry::snapshot().into_iter().find(|(u, _)| *u == a);
    assert_eq!(hit, Some((a.clone(), Some(777))));
}
