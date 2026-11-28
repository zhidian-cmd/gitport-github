//! 切尾器（④）：读 merge 段级读数，三规则动刀。
//! 1. 抢占：段已派出但迟迟未收首帧（或有流字节停滞 2s）→ 整段让出重派。
//! 2. shed：段有效速度低于面板最优的 1/4，且按自身节奏剩余过长 → 切尾重派。
//! 3. 公式切：慢于最优的大段按最佳切尾量公式动刀——C = (R − Ramp_fast·V_slow) ×
//!    V_fast / (V_fast + V_slow)，两边速度先按各自振荡惩罚折算，留下的和切走的同时跑完
//!    （min_split 保底，不切碎；快通道自己也在抖就自动少切）。
//! 4. 看门狗：通道 1s 没收到包 → 通知 crew 重拨该镜像一条新通道（每通道冷却防风暴）。
//!
//! 本模块只出决策；切口统一由 `merge::cut` 执行，切下的尾进 fill → 派发器 held 重派。
use super::merge::CutView;
use std::time::{Duration, Instant};

/// 三规则参数：2s 抢占宽限、2s shed 宽限、按自身速度剩余 2s 以上才值得切、
/// 1/4 速度比、16KB 切片下限、看门狗 1s 停包、重拨冷却 10s。
#[derive(Clone, Copy, Debug)]
pub(super) struct Policy {
    pub(super) preempt_after: Duration,
    pub(super) shed_grace: Duration,
    pub(super) shed_left: Duration,
    pub(super) min_split: u64,
    pub(super) shed_ratio: f64,
    pub(super) watchdog_stall: Duration,
    pub(super) redial_cooldown: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            preempt_after: Duration::from_secs(2),
            shed_grace: Duration::from_secs(2),
            shed_left: Duration::from_secs(2),
            min_split: 16 * 1024,
            shed_ratio: 0.25,
            watchdog_stall: Duration::from_secs(1),
            redial_cooldown: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    /// 未首帧 / 有流停滞：整段让出。
    Preempt,
    /// 慢于最优 1/4 且自身剩余过长：从当前进度切尾。
    Shed,
    /// 慢于最优但没到 shed 阈值的大段：按最佳切尾量公式切走尾部。
    Trim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cut {
    pub(super) start: u64,
    /// 刀口（相对区间）。[start, at) 留下，[at, end) 排补发。
    pub(super) at: u64,
    pub(super) reason: Reason,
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

/// 单段判决。best_eff 取面板最快通道折算振荡惩罚后的有效速度；
/// best_ramp 是它的爬坡毫秒；无样本时 rate=0，除抢占外不动刀。
pub(crate) fn decide(
    v: &CutView,
    best_eff: f64,
    best_ramp: u64,
    now: Instant,
    p: &Policy,
) -> Option<Cut> {
    if v.done || v.cut {
        return None;
    }
    let remaining = v.end.saturating_sub(v.pos);
    if remaining == 0 {
        return None;
    }

    // 抢占：首字节耗时（从派发到首帧）超阈值——没首帧按已等待时长算，
    // 有首帧按 first_at - begin 算；或有流但字节停滞（ stalled_since 由 merge 段级维护）。
    let ttfb = v.first_at.map_or(now.saturating_duration_since(v.begin), |first| {
        first.saturating_duration_since(v.begin)
    });
    let slow_first = ttfb >= p.preempt_after;
    let stalled = v
        .stalled
        .is_some_and(|d| d >= p.preempt_after);
    if slow_first || stalled {
        return Some(Cut {
            start: v.start,
            at: v.pos,
            reason: Reason::Preempt,
        });
    }

    let rate = v.rate.filter(|&r| r > 0.0)?;
    let first = v.first_at?;
    // 本段有效速度：实测速度按自身振荡惩罚折算（抖的慢通道更慢）。
    let v_slow = rate / v.pen.max(f64::EPSILON);
    let own_left_secs = remaining as f64 / v_slow;
    // shed 阈值：有效速度低于面板最优的 1/4（不是自己的 1/4）。
    let much_slower = best_eff > 0.0 && v_slow < best_eff * p.shed_ratio.max(f64::EPSILON);
    // 公式切阈值宽一些：只要比最优慢就值得把尾交给快通道。
    let slower = best_eff > 0.0 && v_slow < best_eff;
    if much_slower
        && now.saturating_duration_since(first) >= p.shed_grace
        && own_left_secs >= p.shed_left.as_secs_f64()
    {
        return Some(Cut {
            start: v.start,
            at: v.pos,
            reason: Reason::Shed,
        });
    }

    // 最佳切尾量：慢于最优但没到 shed 阈值的大段，按公式切走尾部交给快通道，
    // 让留下的与切走的同时传完（快通道爬坡算进它的完成时间）。
    if slower && remaining >= 2 * p.min_split {
        let p_sec = best_ramp as f64 / 1000.0;
        // C = (R − Ramp_fast·V_slow) × V_fast / (V_fast + V_slow)；C ≤ 0 = 留尾自己跑完不比爬坡久。
        let c = (remaining as f64 - p_sec * v_slow) * best_eff / (best_eff + v_slow);
        // 切量不足保底不动刀；封顶留 min_split 在原地跑，两半都不小于 16KB。
        if c >= p.min_split as f64 {
            let cut = (c as u64).min(remaining - p.min_split);
            if cut >= p.min_split {
                return Some(Cut {
                    start: v.start,
                    at: v.end - cut,
                    reason: Reason::Trim,
                });
            }
        }
    }
    None
}
