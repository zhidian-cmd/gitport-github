//! 调度台测试：三公式算术、胜者裁决、速度缺省降级。纯函数，无架无网。
use super::*;
use std::time::Duration;

/// 造候选：id=None 即新建虚拟位；birth_ms=0 表示无建连记忆。
fn cand(
    id: Option<u64>,
    source: &str,
    busy: bool,
    speed: Option<u64>,
    ramp_ms: u64,
    birth_ms: u64,
    inflight: u64,
    queued: u64,
) -> Candidate {
    Candidate {
        chan_id: id,
        source: source.to_string(),
        busy,
        speed_bps: speed,
        ramp: Some(Duration::from_millis(ramp_ms)),
        birth: if birth_ms == 0 { None } else { Some(Duration::from_millis(birth_ms)) },
        inflight,
        queued,
    }
}

const MB: u64 = 1_000_000;

/// 空闲公式：本片 ÷ 速度 + 爬坡。
#[test]
fn idle_ect_is_transfer_plus_ramp() {
    let c = cand(Some(1), "m", false, Some(2 * MB), 50, 0, 0, 0);
    let t = ect(&c, MB).unwrap();
    assert_eq!(t, Duration::from_millis(550), "1MB÷2MB/s=0.5s + 50ms 爬坡");
}

/// 忙碌公式：(在途 + 排队 + 本片) ÷ 速度 + 爬坡——排队的账必须算进完成时间。
#[test]
fn busy_ect_counts_backlog_and_slice() {
    let c = cand(Some(2), "m", true, Some(10 * MB), 10, 0, 3 * MB, 1 * MB);
    let t = ect(&c, MB).unwrap();
    assert_eq!(t, Duration::from_millis(510), "(3M+1M+1M)÷10M/s=0.5s + 10ms");
}

/// 新建公式：传片 + 爬坡 + 建连；建连记忆缺失按收割窗保守顶格。
#[test]
fn new_build_ect_adds_dial_and_fallback() {
    let known = cand(None, "m", false, Some(10 * MB), 20, 100, 0, 0);
    assert_eq!(
        ect(&known, MB).unwrap(),
        Duration::from_millis(220),
        "0.1s 传 + 20ms 爬 + 100ms 建"
    );
    let unknown_dial = cand(None, "m", false, Some(10 * MB), 20, 0, 0, 0);
    assert_eq!(
        ect(&unknown_dial, MB).unwrap(),
        Duration::from_millis(2620),
        "建连无记忆按 2.5s 保守估计"
    );
}

/// 胜者裁决：谁 ECT 小谁干——忙碌通道压账太多时输给空闲慢通道。
#[test]
fn pick_chooses_minimal_ect() {
    let idle_slow = cand(Some(1), "slow", false, Some(2 * MB), 50, 0, 0, 0);
    let busy_fast = cand(Some(2), "fast", true, Some(10 * MB), 10, 0, 9 * MB, 0);
    let win = pick(&[idle_slow, busy_fast], MB).unwrap();
    assert_eq!(win.chan_id, Some(1), "忙碌快腿压 9M 账(1.0s) 输给空闲慢腿(0.55s)");

    let backlog_small = cand(Some(2), "fast", true, Some(10 * MB), 10, 0, 3 * MB, 1 * MB);
    let idle_slow2 = cand(Some(1), "slow", false, Some(2 * MB), 50, 0, 0, 0);
    let win = pick(&[idle_slow2, backlog_small], MB).unwrap();
    assert_eq!(win.chan_id, Some(2), "忙碌快腿只压 4M 账(0.51s) 赢过空闲慢腿(0.55s)");
}

/// 新建位参赛：算出来最便宜才建；建连无记忆时顶格保守估计基本赢不了。
#[test]
fn new_build_wins_only_when_cheapest() {
    let idle = cand(Some(1), "m", false, Some(2 * MB), 50, 0, 0, 0);
    let fresh = cand(None, "fast", false, Some(10 * MB), 20, 100, 0, 0);
    let win = pick(&[idle, fresh], MB).unwrap();
    assert_eq!(win.chan_id, None, "新建 0.22s 赢过空闲 0.55s → 赢了才建");

    let no_dial_mem = cand(None, "fast", false, Some(10 * MB), 20, 0, 0, 0);
    let idle2 = cand(Some(1), "m", false, Some(2 * MB), 50, 0, 0, 0);
    let win = pick(&[idle2, no_dial_mem], MB).unwrap();
    assert_eq!(win.chan_id, Some(1), "建连无记忆(2.5s 顶格) 不该轻举妄动");
}

/// 速度缺省降级：有已知 ECT 时未知者永不出场；全员未知时空闲 > 忙碌 > 新建。
#[test]
fn unknown_speed_ranks_last_and_fallback_order() {
    let unknown = cand(Some(1), "m", false, None, 50, 0, 0, 0);
    let known = cand(Some(2), "n", false, Some(MB), 50, 0, 0, 0);
    let win = pick(&[unknown, known], MB).unwrap();
    assert_eq!(win.chan_id, Some(2), "速度未知者排在已知者之后");

    let mk_idle = || cand(Some(1), "a", false, None, 0, 0, 0, 0);
    let mk_busy = || cand(Some(2), "b", true, None, 0, 0, 5, 0);
    let mk_new = || cand(None, "c", false, None, 0, 0, 0, 0);
    let win = pick(&[mk_busy(), mk_new(), mk_idle()], MB).unwrap();
    assert_eq!(win.chan_id, Some(1), "全未知时空闲在架最便宜");
    let win = pick(&[mk_busy(), mk_new()], MB).unwrap();
    assert_eq!(win.chan_id, Some(2), "没有空闲时忙碌在架次之");
    let win = pick(&[mk_new()], MB).unwrap();
    assert_eq!(win.chan_id, None, "只剩新建时照常开张");
}

/// 空候选无胜者。
#[test]
fn empty_candidates_no_pick() {
    assert!(pick(&[], MB).is_none());
}
