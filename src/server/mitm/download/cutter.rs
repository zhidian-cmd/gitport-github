//! 切尾器（④）：只做一次性校准切，切完即终。
//! 第一个 500ms 稳态窗落定后，派发器首轮是并列盲派（没有 ECT 参考数据），
//! ≥2 通道交卷时按公式切这一次：C = (R − P·V_slow) × V_fast/(V_fast+V_slow)，
//! 慢于最快的活段各切一刀，尾交回派发器重派——此时 ECT 数据已落定、正常工作。
//! 不再有故障切尾/看门狗/摘出：故障没法可靠判断，误伤比漏管更贵；
//! 派发器失误选到慢通道是通道自己的原因，ECT 打分自然会排后它。
use super::merge::CutView;
use std::time::{Duration, Instant};

/// 评估节奏：500ms 一拍。
const CUT_EVAL_EVERY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cut {
    pub(super) start: u64,
    /// 刀口（相对区间）。[start, at) 留下，[at, end) 排补发。
    pub(super) at: u64,
}

/// 切尾器本体：只有节奏和校准锁。
pub(super) struct Cutter {
    /// 上次评估时刻；None = 还没开过拍。
    last_eval: Option<Instant>,
    /// 校准切已落地：切完即终。
    calibrated: bool,
}

impl Default for Cutter {
    fn default() -> Self {
        Self::new()
    }
}

impl Cutter {
    pub(super) fn new() -> Self {
        Self {
            last_eval: None,
            calibrated: false,
        }
    }

    /// 一拍评估（内部 500ms 节奏）：≥2 通道交卷后按公式切这一次（一次性），其余一概不管。
    pub(super) fn evaluate(&mut self, views: &[CutView], now: Instant) -> Vec<Cut> {
        let mut cuts = Vec::new();
        if let Some(t) = self.last_eval {
            if now.saturating_duration_since(t) < CUT_EVAL_EVERY {
                return cuts;
            }
        }
        self.last_eval = Some(now);
        if self.calibrated {
            return cuts;
        }
        let measured: Vec<&CutView> = views.iter().filter(|v| v.rate.is_some()).collect();
        if measured.len() >= 2 {
            let fastest = measured.iter().filter_map(|v| v.rate).fold(0.0f64, f64::max);
            let p_sec = measured
                .iter()
                .find(|v| v.rate == Some(fastest))
                .map(|v| v.ramp as f64 / 1000.0)
                .unwrap_or(0.0);
            cuts = calibration_cuts(views, fastest, p_sec);
            self.calibrated = true;
        }
        cuts
    }
}

/// 校准切尾量：C = (R − P·V_slow) × V_fast/(V_fast+V_slow)。
/// 留下的和切走的同时传完；C ≤ 0 = 留尾自己跑完不比快通道爬坡久，切 0。
pub(crate) fn calibration_cut(remaining: u64, v_slow: f64, v_fast: f64, p_sec: f64) -> Option<u64> {
    let c = (remaining as f64 - p_sec * v_slow) * v_fast / (v_fast + v_slow);
    if c <= 0.0 {
        return None;
    }
    Some((c as u64).min(remaining))
}

/// 校准切尾（一次性）：对已交卷且慢于最快的活段按公式各切一刀；
/// 未交卷 / 并列最快 / 已 done 的不动；无差距返回空。
pub(crate) fn calibration_cuts(views: &[CutView], fastest: f64, p_sec: f64) -> Vec<Cut> {
    let mut out = Vec::new();
    if fastest <= 0.0 {
        return out;
    }
    for v in views {
        if v.done || v.cut {
            continue;
        }
        let Some(rate) = v.rate.filter(|&r| r > 0.0 && r < fastest) else {
            continue;
        };
        let Some(cut_bytes) = calibration_cut(v.end.saturating_sub(v.pos), rate, fastest, p_sec)
        else {
            continue;
        };
        if cut_bytes > 0 {
            out.push(Cut {
                start: v.start,
                at: v.end - cut_bytes,
            });
        }
    }
    out
}
