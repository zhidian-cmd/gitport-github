//! 调度纯逻辑单测：ect 计算与全局 ect 估算。

use super::*;

fn snap(speed: f64, busy: bool, remain: u64) -> Snap {
    Snap {
        speed,
        busy,
        remain,
    }
}

#[test]
fn current_ect_running_and_idle() {
    assert!((current_ect(&snap(1000.0, true, 5000)) - 5.0).abs() < 1e-9);
    assert_eq!(current_ect(&snap(1000.0, false, 0)), 0.0);
}

#[test]
fn ect_after_adds_piece_time() {
    let s = snap(1000.0, true, 5000);
    assert!((ect_after(&s, 2000) - 7.0).abs() < 1e-9);
    let idle = snap(1000.0, false, 0);
    assert!((ect_after(&idle, 2000) - 2.0).abs() < 1e-9);
}

#[test]
fn global_ect_is_remaining_over_total_speed() {
    // 两通道各 1000，剩余 4000 → 2s。
    let chans = vec![snap(1000.0, false, 0), snap(1000.0, false, 0)];
    assert!((global_ect(&chans, 4000) - 2.0).abs() < 1e-9);
    // 无速度 → 无穷大。
    let dead = vec![snap(0.0, false, 0)];
    assert_eq!(global_ect(&dead, 4000), f64::MAX);
}

#[test]
fn new_channel_lowers_global_ect_when_worth() {
    // 一条 1000 通道，剩余 4000 → 4s；加一条 1000（建连 0）→ 2s，降低。
    let chans = vec![snap(1000.0, false, 0)];
    let before = global_ect(&chans, 4000);
    let after = global_ect_with_new(&chans, 4000, 1000.0, 0, 0);
    assert!(after < before, "加通道应降 ect: {before} -> {after}");
    assert!((after - 2.0).abs() < 1e-9);
}

#[test]
fn new_channel_cost_can_outweigh_gain() {
    // 剩余很少（1000 字节）、建连很贵（10s）：加了反而更久。
    let chans = vec![snap(1000.0, false, 0)];
    let before = global_ect(&chans, 1000);
    let after = global_ect_with_new(&chans, 1000, 1000.0, 10_000, 0);
    assert!(after > before, "建连成本 10s 盖过收益: {before} -> {after}");
}
