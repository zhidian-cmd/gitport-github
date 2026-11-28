//! ECT 竞速挑选测试：ramp 翻盘、冷启动轮转、二级判据、失败降权。
use super::*;
use std::sync::atomic::Ordering;

/// ECT 派发把本家 ramp 加进分数：同吞吐下爬坡小的胜；ramp 足够大时能翻盘。
#[test]
fn ect_adds_ramp_to_score() {
    let fast = pool::load_of("ect-ramp-a.test");
    fast.steady_rate_bps.store(200 * 1024 * 1024, Ordering::Relaxed);
    fast.ramp_ms.store(400, Ordering::Relaxed);
    let slow = pool::load_of("ect-ramp-b.test");
    slow.steady_rate_bps.store(200 * 1024 * 1024, Ordering::Relaxed);
    slow.ramp_ms.store(100, Ordering::Relaxed);
    let chain = vec!["ect-ramp-a.test".to_string(), "ect-ramp-b.test".to_string()];
    assert_eq!(pick(&chain, 1024), 1, "同吞吐下爬坡小的胜");
    // 翻盘：A 吞吐略快但 ramp 巨大 → 选 B。
    fast.steady_rate_bps.store(800 * 1024 * 1024, Ordering::Relaxed);
    fast.ramp_ms.store(2000, Ordering::Relaxed);
    assert_eq!(pick(&chain, 1024), 1, "ramp 项能翻转排序");
    fast.steady_rate_bps.store(0, Ordering::Relaxed);
    fast.ramp_ms.store(0, Ordering::Relaxed);
    slow.steady_rate_bps.store(0, Ordering::Relaxed);
    slow.ramp_ms.store(0, Ordering::Relaxed);
}

/// 无稳态速度的候选在 ECT 里按无穷大垫底。
#[test]
fn ect_after_retirement_unprobed_loses_to_probed_slow() {
    let slow = pool::load_of("retire-slow.test");
    slow.steady_rate_bps.store(20 * 1024 * 1024, Ordering::Relaxed); // 已交卷的慢腿
    let unprobed = pool::load_of("retire-unprobed.test");
    unprobed.steady_rate_bps.store(0, Ordering::Relaxed);
    let chain = vec![
        "retire-slow.test".to_string(),
        "retire-unprobed.test".to_string(),
    ];
    assert_eq!(
        pick(&chain, 1024),
        0,
        "未交卷者 ECT 无穷大, 已交卷的慢腿也胜出(先验不再掺和)"
    );
    slow.steady_rate_bps.store(0, Ordering::Relaxed);
}

/// 直连同台：candidates = 镜像 + direct/{host}，ECT 统一派发。
#[test]
fn direct_competes_as_candidate() {
    let chain = vec!["cand-m.test".to_string()];
    let cands = [chain.as_slice(), &[pool::direct_load_key("cand-host.test")][..]];
    let all: Vec<String> = cands.concat();
    // 直连快(1.6GB/s 实测) 镜像未交卷(ECT 无穷大垫底): 直连胜出。
    let d = pool::load_of(&pool::direct_load_key("cand-host.test"));
    d.steady_rate_bps.store(1600 * 1024 * 1024, Ordering::Relaxed);
    let picked = pick(&all, 8 * 1024 * 1024);
    assert_eq!(
        all[picked],
        pool::direct_load_key("cand-host.test"),
        "直连快时应胜出"
    );
    // 直连失败降权后 → 轮到镜像。
    pool::mark_fail(&d, false);
    let picked = pick(&all, 8 * 1024 * 1024);
    assert_eq!(all[picked], "cand-m.test", "直连降权后应选镜像");
    d.steady_rate_bps.store(0, Ordering::Relaxed);
    d.fail_until.store(0, Ordering::Relaxed);
    // 零镜像: candidates 只有直连, pick 恒 0(直连键)。
    let only_direct = vec![pool::direct_load_key("cand-host.test")];
    assert_eq!(all.len(), 2, "镜像+直连=2 候选");
    assert_eq!(pick(&only_direct, 1024), 0, "零镜像时候选=仅直连");
}

/// 忙而快的胜过闲而慢的；快镜像在途过深则公式自纠改选空闲者。
#[test]
fn ect_prefers_busy_fast_over_idle_slow() {
    let a = pool::load_of("ect-a.test");
    let b = pool::load_of("ect-b.test");
    a.in_flight_bytes.store(512 * 1024, Ordering::Relaxed);
    a.steady_rate_bps
        .store(1024 * 1024 * 1024, Ordering::Relaxed); // 1GB/s，10MB 排空 ~10ms
    b.in_flight_bytes.store(0, Ordering::Relaxed);
    b.steady_rate_bps
        .store(100 * 1024 * 1024, Ordering::Relaxed); // 100MB/s，10MB 排空 100ms
    let chain = vec!["ect-a.test".to_string(), "ect-b.test".to_string()];
    // A 在途 0.5MB 按 1GB/s ≈ 10ms < B 100ms → A。
    assert_eq!(pick(&chain, 10 * 1024 * 1024), 0);
    // A 在途 100MB → 110ms > B 100ms → B。
    a.in_flight_bytes
        .store(100 * 1024 * 1024, Ordering::Relaxed);
    assert_eq!(pick(&chain, 10 * 1024 * 1024), 1);
    a.in_flight_bytes.store(0, Ordering::Relaxed);
    a.steady_rate_bps.store(0, Ordering::Relaxed);
    b.steady_rate_bps.store(0, Ordering::Relaxed);
}

/// 段级派发无视 ttfb，快镜像按纯排水胜出。
#[test]
fn ect_ignores_ttfb_for_segments() {
    let fast = pool::load_of("ect-fast.test");
    fast.steady_rate_bps
        .store(1600 * 1024 * 1024, Ordering::Relaxed);
    fast.ttfb_ms.store(600, Ordering::Relaxed);
    let slow = pool::load_of("ect-slow.test");
    slow.steady_rate_bps.store(200 * 1024 * 1024, Ordering::Relaxed);
    let chain = vec!["ect-fast.test".to_string(), "ect-slow.test".to_string()];
    assert_eq!(
        pick(&chain, 2 * 1024 * 1024),
        0,
        "纯排水 20ms < 160ms, 快镜像胜"
    );
    fast.steady_rate_bps.store(0, Ordering::Relaxed);
    fast.ttfb_ms.store(0, Ordering::Relaxed);
    slow.steady_rate_bps.store(0, Ordering::Relaxed);
}

/// 全零历史(ECT 同为无穷大、并列) → 轮转均摊；在途越深越垫底，闲者胜出。
#[test]
fn cold_start_falls_back_to_chain_order() {
    let a = pool::load_of("cold-a.test");
    let b = pool::load_of("cold-b.test");
    a.steady_rate_bps.store(0, Ordering::Relaxed);
    b.steady_rate_bps.store(0, Ordering::Relaxed);
    a.in_flight_bytes.store(0, Ordering::Relaxed);
    b.in_flight_bytes.store(0, Ordering::Relaxed);
    let chain = vec!["cold-a.test".to_string(), "cold-b.test".to_string()];
    // 全零历史 → ECT 同为无穷大 → 并列 → 轮转(先验已退役, 不再按链位铺开)。
    a.in_flight_streams.store(0, Ordering::Relaxed);
    b.in_flight_streams.store(0, Ordering::Relaxed);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..20 {
        seen.insert(pick(&chain, 1024));
    }
    assert!(
        seen.contains(&0) && seen.contains(&1),
        "冷启动全空应轮转均摊, 不塞链头: {seen:?}"
    );
    // 在途拉开 → 严格选闲者。
    a.in_flight_bytes.store(8 * 1024 * 1024, Ordering::Relaxed);
    assert_eq!(pick(&chain, 1024), 1, "零历史档内按在途字节分");
    a.in_flight_bytes.store(0, Ordering::Relaxed);
    a.in_flight_streams.store(0, Ordering::Relaxed);
    b.in_flight_streams.store(0, Ordering::Relaxed);
}

/// 二级判据：ECT 并列组内选在途流最少者，流数也相同才轮转。
#[test]
fn tie_prefers_fewer_inflight_streams() {
    let a = pool::load_of("streams-a.test");
    let b = pool::load_of("streams-b.test");
    a.in_flight_bytes.store(0, Ordering::Relaxed);
    b.in_flight_bytes.store(0, Ordering::Relaxed);
    // A: 400MB/s × 1 流 = 400M；B: 200MB/s × 2 流 = 400M → ECT 并列。
    a.steady_rate_bps
        .store(400 * 1024 * 1024, Ordering::Relaxed);
    b.steady_rate_bps
        .store(200 * 1024 * 1024, Ordering::Relaxed);
    a.in_flight_streams.store(1, Ordering::Relaxed);
    b.in_flight_streams.store(2, Ordering::Relaxed);
    let chain = vec!["streams-a.test".to_string(), "streams-b.test".to_string()];
    // 容量并列、ECT 相等 → 选流少的 A。
    for _ in 0..10 {
        assert_eq!(pick(&chain, 1024), 0, "ECT 并列时流少的 A 应胜出");
    }
    // 流数也对齐（各 2 流，B 降速到 400MB/s 保持容量并列）→ 轮转。
    a.in_flight_streams.store(2, Ordering::Relaxed);
    a.steady_rate_bps
        .store(200 * 1024 * 1024, Ordering::Relaxed);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..20 {
        seen.insert(pick(&chain, 1024));
    }
    assert!(
        seen.contains(&0) && seen.contains(&1),
        "ECT 与流数都并列应轮转: {seen:?}"
    );
    // 清场。
    a.in_flight_streams.store(0, Ordering::Relaxed);
    b.in_flight_streams.store(0, Ordering::Relaxed);
    a.steady_rate_bps.store(0, Ordering::Relaxed);
    b.steady_rate_bps.store(0, Ordering::Relaxed);
}

/// ECT 无容差：速度差 4% 也严格选快者，仅完全相等才走二级。
#[test]
fn ect_strict_minimum_no_tolerance() {
    let a = pool::load_of("tie-a.test");
    let b = pool::load_of("tie-b.test");
    a.in_flight_bytes.store(0, Ordering::Relaxed);
    b.in_flight_bytes.store(0, Ordering::Relaxed);
    let chain = vec!["tie-a.test".to_string(), "tie-b.test".to_string()];
    // 速度差 4% → 恒选快者 b(容差时代会轮转)。
    a.steady_rate_bps
        .store(400 * 1024 * 1024, Ordering::Relaxed);
    b.steady_rate_bps
        .store(416 * 1024 * 1024, Ordering::Relaxed); // +4%
    for _ in 0..10 {
        assert_eq!(
            pick(&chain, 8 * 1024 * 1024),
            1,
            "无容差: 4% 差距也严格选快"
        );
    }
    a.steady_rate_bps.store(0, Ordering::Relaxed);
    b.steady_rate_bps.store(0, Ordering::Relaxed);
}

#[test]
fn recent_failure_deprioritized() {
    let a = pool::load_of("fail-a.test");
    let b = pool::load_of("fail-b.test");
    a.steady_rate_bps.store(0, Ordering::Relaxed);
    b.steady_rate_bps.store(0, Ordering::Relaxed);
    a.in_flight_bytes.store(0, Ordering::Relaxed);
    b.in_flight_bytes.store(0, Ordering::Relaxed);
    let chain = vec!["fail-a.test".to_string(), "fail-b.test".to_string()];
    pool::mark_fail(&a, false);
    assert_eq!(pick(&chain, 1024), 1);
    // 全体都在窗内：放开过滤，ECT 照常按吞吐选（b 有历史胜过零历史的 a）。
    pool::mark_fail(&b, false);
    b.steady_rate_bps.store(200 * 1024 * 1024, Ordering::Relaxed);
    assert_eq!(pick(&chain, 1024), 1);
    a.fail_until.store(0, Ordering::Relaxed);
    b.fail_until.store(0, Ordering::Relaxed);
}

/// 振荡惩罚进 ECT：同速度下稳通道分数 < 抖通道；惩罚=1 时与老公式逐位一致。
#[test]
fn ect_penalizes_volatile_channel() {
    let steady = pool::load_of("vol-steady.test");
    steady.steady_rate_bps.store(8 * 1024 * 1024, Ordering::Relaxed);
    steady.in_flight_streams.store(1, Ordering::Relaxed);
    steady.in_flight_bytes.store(0, Ordering::Relaxed);
    let wild = pool::load_of("vol-wild.test");
    wild.steady_rate_bps.store(8 * 1024 * 1024, Ordering::Relaxed);
    wild.in_flight_streams.store(1, Ordering::Relaxed);
    wild.in_flight_bytes.store(0, Ordering::Relaxed);
    // 都还没结算样本（通道刚起跑）→ 惩罚=1，分数逐位一致。
    assert_eq!(
        ect_score(&steady, 8 * 1024 * 1024),
        ect_score(&wild, 8 * 1024 * 1024),
        "惩罚=1 时与老公式逐位一致"
    );
    // 抖通道：结算样本 10 → 1（B/ms 口径），CV 爆表。
    wild.hub.settle_sample(10.0);
    wild.hub.settle_sample(1.0);
    let pen = wild.hub.penalty();
    assert!(pen > 1.0, "突降要吃惩罚");
    assert!(pen <= 4.0, "惩罚封顶 4");
    assert!(
        ect_score(&steady, 8 * 1024 * 1024) < ect_score(&wild, 8 * 1024 * 1024),
        "同速度下稳的 ECT 更小（抖的 10MB/s 输给稳的 8MB/s 语义）"
    );
    steady.steady_rate_bps.store(0, Ordering::Relaxed);
    wild.steady_rate_bps.store(0, Ordering::Relaxed);
}
