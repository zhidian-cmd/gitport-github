//! 调度纯逻辑单测：全局 ect 估算。

use super::*;

#[test]
fn global_ect_is_remaining_over_total_speed() {
    // 两通道各 1000，剩余 4000 → 2s。
    let chans = vec![Snap { speed: 1000.0 }, Snap { speed: 1000.0 }];
    assert!((global_ect(&chans, 4000) - 2.0).abs() < 1e-9);
    // 无速度 → 无穷大。
    let dead = vec![Snap { speed: 0.0 }];
    assert_eq!(global_ect(&dead, 4000), f64::MAX);
}
