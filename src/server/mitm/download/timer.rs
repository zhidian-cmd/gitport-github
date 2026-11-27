//! 通道计时器（阶段②）：ECT 打分 + 快完成速度样本。
//! 爬坡/首字节/稳态/冻结由 mirror.rs 的 MirrorLoad 与 detector 供数：
//! 稳态 350ms+150ms 窗口落定后每 100ms 由 MergeBody 刷新；流数归零=片下完，单记下完耗时，不判冻结。
use super::mirror::MirrorLoad;
use std::sync::atomic::Ordering;

/// ECT：预计完成时间（ms 量纲）。无先验速度时垫底，再按在途字节 + 爬坡排；有速度时按容量折算。
pub(crate) fn ect_score(load: &MirrorLoad, new_bytes: u64) -> u64 {
    let rate = load.steady_rate_bps.load(Ordering::Relaxed);
    let ramp = load.ramp_ms.load(Ordering::Relaxed);
    let inflight = load.in_flight_bytes.load(Ordering::Relaxed);
    if rate == 0 {
        return u64::MAX / 2 + inflight + ramp;
    }
    let streams = load.in_flight_streams.load(Ordering::Relaxed).max(1);
    let capacity = rate.saturating_mul(streams);
    inflight
        .saturating_add(new_bytes)
        .saturating_mul(1000)
        / capacity.max(1)
        + ramp
}

/// 极快完成（<350ms 拿不到窗口速度）时，用 [首字节,归零] 的下完耗时算速度样本供 ECT。
pub(crate) fn quick_done_bps(bytes: u64, done_ms: u64) -> u64 {
    if done_ms == 0 {
        u64::MAX
    } else {
        bytes.saturating_mul(1000) / done_ms
    }
}
