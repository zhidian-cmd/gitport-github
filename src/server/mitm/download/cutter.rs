//! 切尾器（④）：只做故障切尾，慢不切——"到底慢不慢"没有派发器的 ECT 判断得准，
//! 慢通道由在途字节/振荡惩罚打分天然排后，轮不到刀。
//! 节奏：每 500ms 评估一次，切一次即待机到下一拍。
//! 1. 故障切尾：段派出后 2s 没首帧，或有流但 2s 没字节 → 整段让出重派。
//! 2. 看门狗：通道 1s 没收到包 → 通知 crew 重拨该镜像一条新通道（每通道冷却防风暴）。
use super::merge::CutView;
use std::time::{Duration, Instant};

/// 故障判据：2s 没首帧 / 2s 没字节；看门狗 1s 没包；重拨冷却 10s。
#[derive(Clone, Copy, Debug)]
pub(super) struct Policy {
    pub(super) preempt_after: Duration,
    pub(super) watchdog_stall: Duration,
    pub(super) redial_cooldown: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            preempt_after: Duration::from_secs(2),
            watchdog_stall: Duration::from_secs(1),
            redial_cooldown: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cut {
    pub(super) start: u64,
    /// 刀口（相对区间）。[start, at) 留下，[at, end) 排补发。
    pub(super) at: u64,
}

/// 看门狗判决：该通道 1s 没收到包、且不在重拨冷却期内 → 该叫 crew 重拨一次。
pub(super) fn watchdog_due(
    stalled: Option<Duration>,
    last_redial: Option<Instant>,
    now: Instant,
    p: &Policy,
) -> bool {
    let Some(d) = stalled else {
        return false;
    };
    if d < p.watchdog_stall {
        return false;
    }
    match last_redial {
        None => true,
        Some(t) => now.saturating_duration_since(t) >= p.redial_cooldown,
    }
}

/// 单段故障判决：只认"没首帧/没字节"的故障，慢不切。
pub(crate) fn decide(v: &CutView, now: Instant, p: &Policy) -> Option<Cut> {
    if v.done || v.cut {
        return None;
    }
    if v.end.saturating_sub(v.pos) == 0 {
        return None;
    }
    // 派出后迟迟未收首帧——没首帧按已等待时长算，有首帧按 first_at - begin 算；
    // 或有流但字节停滞（stalled_since 由 merge 段级维护，缓冲满不设，天然免误伤）。
    let ttfb = v.first_at.map_or(now.saturating_duration_since(v.begin), |first| {
        first.saturating_duration_since(v.begin)
    });
    let stalled = v
        .stalled
        .is_some_and(|d| d >= p.preempt_after);
    if ttfb >= p.preempt_after || stalled {
        return Some(Cut {
            start: v.start,
            at: v.pos,
        });
    }
    None
}

/// 校准切尾量（一次性校准用）：C = (R − P·V_slow) × V_fast/(V_fast+V_slow)。
/// 留下的和切走的同时传完；C ≤ 0 = 留尾自己跑完不比快通道爬坡久，切 0。
pub(crate) fn calibration_cut(remaining: u64, v_slow: f64, v_fast: f64, p_sec: f64) -> Option<u64> {
    let c = (remaining as f64 - p_sec * v_slow) * v_fast / (v_fast + v_slow);
    if c <= 0.0 {
        return None;
    }
    Some((c as u64).min(remaining))
}
