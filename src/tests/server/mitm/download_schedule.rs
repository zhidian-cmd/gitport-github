//! 调度纯逻辑单测：ect 计算、均分、贪心、四切法选最小。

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
    // 在跑：剩余 / 速度。
    assert!((current_ect(&snap(1000.0, true, 5000)) - 5.0).abs() < 1e-9);
    // 空闲：0。
    assert_eq!(current_ect(&snap(1000.0, false, 0)), 0.0);
}

#[test]
fn ect_after_adds_piece_time() {
    // 在跑 5s + 再派 2000 字节 @1000 = 2s → 7s。
    let s = snap(1000.0, true, 5000);
    assert!((ect_after(&s, 2000) - 7.0).abs() < 1e-9);
    // 空闲派 2000 字节 = 2s。
    let idle = snap(1000.0, false, 0);
    assert!((ect_after(&idle, 2000) - 2.0).abs() < 1e-9);
}

#[test]
fn ect_new_includes_dial_and_ramp() {
    // 1000 字节 / 1000 速度 = 1s + (200+300)ms = 1.5s。
    assert!((ect_new(1000.0, 200, 300, 1000) - 1.5).abs() < 1e-9);
}

#[test]
fn split_even_covers_exactly() {
    let pieces = split_even(1000, 3);
    let total: u64 = pieces.iter().map(|c| c.len()).sum();
    assert_eq!(total, 1000);
    assert_eq!(pieces[0].start, 0);
    for i in 1..pieces.len() {
        assert_eq!(pieces[i].start, pieces[i - 1].end, "片必须首尾相接");
    }
    assert_eq!(pieces.last().unwrap().end, 1000);
}

#[test]
fn greedy_prefers_faster_channel() {
    // 快慢两通道，2 片等大：贪心应让快的多担，最大完成时间低于全给慢的。
    let chans = vec![snap(1000.0, false, 0), snap(100.0, false, 0)];
    let pieces = split_even(2000, 2);
    let secs = greedy_secs(&chans, &pieces);
    // 快通道担两片 = 2s，慢通道 0；最大 = 2s。
    assert!(secs <= 2.01, "贪心应把片尽量给快通道, 实得 {secs}");
}

#[test]
fn best_strategy_picks_fastest_plan() {
    // 两个等速通道，剩余 4000：最优总 ect 约 4000/2000 = 2s。
    let chans = vec![snap(1000.0, false, 0), snap(1000.0, false, 0)];
    let (st, secs, pieces) = best_strategy(&chans, 4000);
    assert!((secs - 2.0).abs() < 0.01, "等速两通道 2s, 实得 {secs} ({st:?})");
    let covered: u64 = pieces.iter().map(|c| c.len()).sum();
    assert_eq!(covered, 4000);
}
