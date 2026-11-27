//! 切尾器（阶段③）：读 merge 段级读数，按参考项目三规则动刀。
//! 1. 抢占：段已派出但迟迟未收首帧（或有流字节停滞）→ 整段让出重派。
//! 2. shed：段速低于面板最优的 1/4，且按自身节奏剩余过长 → 切尾重派。
//! 3. 对半切：最大未完成段对半，尾半交快通道（min_split 保底，不切碎）。
//!
//! 本模块只出决策；切口统一由 `merge::cut` 执行，切下的尾进 fill → 派发器 held 重派。
use super::merge::CutView;
use std::time::{Duration, Instant};

/// 三规则参数（参考 planner.rs / download.rs）：2s 抢占宽限、2s shed 宽限、
/// 按自身速度剩余 2s 以上才值得切、1/4 速度比、16KB 切片下限。
#[derive(Clone, Copy, Debug)]
pub(super) struct Policy {
    pub(super) preempt_after: Duration,
    pub(super) shed_grace: Duration,
    pub(super) shed_left: Duration,
    pub(super) min_split: u64,
    pub(super) shed_ratio: f64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            preempt_after: Duration::from_secs(2),
            shed_grace: Duration::from_secs(2),
            shed_left: Duration::from_secs(2),
            min_split: 16 * 1024,
            shed_ratio: 0.25,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    /// 未首帧 / 有流停滞：整段让出。
    Preempt,
    /// 慢于最优 1/4 且自身剩余过长：从当前进度切尾。
    Shed,
    /// 最大段对半切，尾半交快通道。
    Halve,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cut {
    pub(super) start: u64,
    /// 刀口（相对区间）。[start, at) 留下，[at, end) 排补发。
    pub(super) at: u64,
    pub(super) reason: Reason,
}

/// 单段判决。best_rate 取面板活段/已完成段的最快稳态速度；无样本时 rate=0，除抢占外不动刀。
pub(crate) fn decide(v: &CutView, best_rate: f64, now: Instant, p: &Policy) -> Option<Cut> {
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
    // shed：明显慢 + 过了宽限期 + 按自身速度还要跑很久。
    let own_left_secs = remaining as f64 / rate;
    // shed 阈值：低于面板最优的 1/4（不是自己的 1/4）。
    let much_slower = best_rate > 0.0 && rate < best_rate * p.shed_ratio.max(f64::EPSILON);
    // 对半切阈值宽一些：只要比最优慢就值得把尾半交给快通道。
    let slower = best_rate > 0.0 && rate < best_rate;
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

    // 对半切：慢于最优但没到 shed 阈值的大段，留下/切走都不小于 min_split。
    if slower && remaining >= 2 * p.min_split {
        let keep = remaining / 2;
        if keep >= p.min_split && remaining - keep >= p.min_split {
            return Some(Cut {
                start: v.start,
                at: v.pos + keep,
                reason: Reason::Halve,
            });
        }
    }
    None
}
