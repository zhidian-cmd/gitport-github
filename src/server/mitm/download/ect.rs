//! 工具：ECT 打分 + 快完成速度样本 + 链上竞速挑选。
//! 爬坡/首字节/稳态由 pool.rs 的 ChannelState 供数：稳态 350ms+150ms 窗口落定后
//! 由 MergeBody 刷新；流数归零=片下完，单记下完耗时。
use super::pool::{self, ChannelState};
use crate::util::now_ms;
use std::sync::atomic::{AtomicU64, Ordering};

/// 振荡惩罚（无单位）：1 + K×CV，CV 封顶 2 → 惩罚封顶 4；结算样本不足 2 恒 1。
/// 抖的通道分母被压小、ECT 变大，派发器自然少派；惩罚=1 时与老公式逐位一致。
pub(super) fn vol_penalty(st: &ChannelState) -> f64 {
    st.hub.penalty()
}

/// ECT：预计完成时间（ms 量纲）。无先验速度时垫底，再按在途字节 + 爬坡排；有速度时按容量折算。
/// 分母 = 稳态速度 × 振荡惩罚 × 在途流数：抖的 10MB/s 输给稳的 8MB/s。
pub(crate) fn ect_score(st: &ChannelState, new_bytes: u64) -> u64 {
    let rate = st.steady_rate_bps.load(Ordering::Relaxed);
    let ramp = st.ramp_ms.load(Ordering::Relaxed);
    let inflight = st.in_flight_bytes.load(Ordering::Relaxed);
    if rate == 0 {
        return u64::MAX / 2 + inflight + ramp;
    }
    let streams = st.in_flight_streams.load(Ordering::Relaxed).max(1);
    let capacity = rate.saturating_mul(streams);
    let pen = vol_penalty(st);
    if pen <= 1.0 {
        inflight
            .saturating_add(new_bytes)
            .saturating_mul(1000)
            / capacity.max(1)
            + ramp
    } else {
        // 整式转 f64：惩罚项带小数，整数乘除装不下。
        (inflight.saturating_add(new_bytes) as f64 * 1000.0 * pen / capacity.max(1) as f64) as u64
            + ramp
    }
}

/// 极快完成（<350ms 拿不到窗口速度）时，用 [首字节,归零] 的下完耗时算速度样本供 ECT。
pub(crate) fn quick_done_bps(bytes: u64, done_ms: u64) -> u64 {
    if done_ms == 0 {
        u64::MAX
    } else {
        bytes.saturating_mul(1000) / done_ms
    }
}

/// 轮转计数器：并列候选间均摊。
static TIE_ROTATOR: AtomicU64 = AtomicU64::new(0);

/// 链上竞速挑选（旧链 chain_fetch 用）：score 最小者胜；完全相等按在途流数，再并列轮转。
/// 健康过滤：有失败窗的候选靠后，全体都在窗内则放开。
pub(super) fn pick(chain: &[String], new_bytes: u64) -> usize {
    let now = now_ms();
    let states: Vec<std::sync::Arc<ChannelState>> = chain.iter().map(|m| pool::load_of(m)).collect();

    let healthy = |st: &ChannelState, allow_recent_failures: bool| -> bool {
        allow_recent_failures || !pool::fail_window_active(st, now)
    };
    for allow_recent_failures in [false, true] {
        let elig: Vec<usize> = (0..states.len())
            .filter(|&i| healthy(&states[i], allow_recent_failures))
            .collect();
        if elig.is_empty() {
            continue;
        }
        // 绝对最小; 完全相等才二级判据。
        let best = elig
            .iter()
            .map(|&i| ect_score(&states[i], new_bytes))
            .min()
            .unwrap_or(u64::MAX);
        let tied: Vec<usize> = elig
            .into_iter()
            .filter(|&i| ect_score(&states[i], new_bytes) == best)
            .collect();
        if tied.len() == 1 {
            return tied[0];
        }
        // 完全相等: 在途流数最少者胜; 流数也相同才轮转均摊。
        let min_streams = tied
            .iter()
            .map(|&i| states[i].in_flight_streams.load(Ordering::Relaxed))
            .min()
            .unwrap_or(0);
        let fewest: Vec<usize> = tied
            .into_iter()
            .filter(|&i| states[i].in_flight_streams.load(Ordering::Relaxed) == min_streams)
            .collect();
        if fewest.len() == 1 {
            return fewest[0];
        }
        let n = TIE_ROTATOR.fetch_add(1, Ordering::Relaxed);
        return fewest[(n % fewest.len() as u64) as usize];
    }
    0
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/ect.rs"]
mod tests;
