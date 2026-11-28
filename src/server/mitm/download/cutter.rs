//! 切尾器（④）：自带账本的机器人——节奏（500ms 一拍）、校准一次性、重拨冷却、摘出名册。
//! 慢不切："到底慢不慢"没有派发器的 ECT 判断得准，慢通道由在途字节/振荡惩罚打分天然排后。
//! 职责三条：
//! 1. 测速出结果的头一拍：首帧都没到的通道摘出（测速的意义），已交卷的按公式校准切这一次
//!    （派发器首轮是并列盲派，C = (R − P·V_slow) × V_fast/(V_fast+V_slow)）。
//! 2. 故障切尾：有流但 2s 没字节 → 尾巴让出重派（至多一刀，切完待机到下一拍）。
//! 3. 看门狗：通道 1s 没收到包 → 通知 crew 重拨该镜像（每通道冷却防风暴）。
//! 本模块只出决策（Actions），切与重拨由派发器照单执行。
use super::merge::CutView;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// 故障判据：2s 没首帧 / 2s 没字节；看门狗 1s 没包；重拨冷却 10s；评估 500ms 一拍。
pub(super) struct Policy {
    preempt_after: Duration,
    watchdog_stall: Duration,
    redial_cooldown: Duration,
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

/// 评估节奏：500ms 一拍，切一次即待机。
const CUT_EVAL_EVERY: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cut {
    pub(super) start: u64,
    /// 刀口（相对区间）。[start, at) 留下，[at, end) 排补发。
    pub(super) at: u64,
}

/// 一拍评估的产出，派发器照单执行。
pub(super) struct Actions {
    /// 测速没产出（首帧没到）的通道 key：请出面板候选，片尾转补发。
    pub(super) drop_channels: Vec<String>,
    /// 刀口（校准切可多刀；故障切至多一刀）。
    pub(super) cuts: Vec<Cut>,
    /// 看门狗要重拨的镜像 base。
    pub(super) redials: Vec<String>,
}

/// 切尾器本体：节奏/校准/重拨冷却/摘出名册都是它自己的账。
pub(super) struct Cutter {
    /// 上次评估时刻；None = 还没开过拍。
    last_eval: Option<Instant>,
    /// 测速出结果并校准过：之后慢不切，刀只认故障。
    calibrated: bool,
    redialed: HashMap<String, Instant>,
    dropped: HashSet<String>,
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
            redialed: HashMap::new(),
            dropped: HashSet::new(),
        }
    }

    /// 通道是否已被摘出（测速没产出）。
    pub(super) fn is_dropped(&self, owner: &str) -> bool {
        self.dropped.contains(owner)
    }

    /// 一拍评估（内部 500ms 节奏）：看门狗重拨 + 首拍摘出 + 校准切（一次性）+ 故障切尾。
    pub(super) fn evaluate(&mut self, views: &[CutView], now: Instant) -> Actions {
        let mut actions = Actions {
            drop_channels: Vec::new(),
            cuts: Vec::new(),
            redials: Vec::new(),
        };
        if let Some(t) = self.last_eval {
            if now.saturating_duration_since(t) < CUT_EVAL_EVERY {
                return actions;
            }
        }
        self.last_eval = Some(now);
        let p = Policy::default();

        // 看门狗：1s 停包重拨（摘出过的通道不再看）。
        for v in views {
            if v.done || self.dropped.contains(&v.owner) {
                continue;
            }
            let last = self.redialed.get(&v.owner).copied();
            if !watchdog_due(v.stalled, last, now, &p) {
                continue;
            }
            if v.owner.starts_with("direct/") {
                continue; // 直连通道由池自管，不重拨
            }
            let base = v.owner.split('#').next().unwrap_or(&v.owner).to_string();
            self.redialed.insert(v.owner.clone(), now);
            actions.redials.push(base);
        }

        // 测速出结果（首个落定的窗）：首帧都没到的摘出；已交卷的按公式校准切这一次。
        // 没出结果前啥也不切——数据还没出来，急不得。
        if !self.calibrated {
            let fastest = views.iter().filter_map(|v| v.rate).fold(0.0f64, f64::max);
            if fastest <= 0.0 {
                return actions;
            }
            self.calibrated = true;
            for v in views {
                if v.done || v.first_at.is_some() {
                    continue;
                }
                self.dropped.insert(v.owner.clone());
                actions.drop_channels.push(v.owner.clone());
            }
            let p_sec = views
                .iter()
                .find(|v| v.rate == Some(fastest))
                .map(|v| v.ramp as f64 / 1000.0)
                .unwrap_or(0.0);
            actions.cuts = calibration_cuts(views, fastest, p_sec);
            return actions; // 校准拍切完即待机，故障切尾从下一拍起
        }

        // 故障切尾：只认"没首帧/没字节"，至多一刀，切完本拍待机。
        for v in views {
            if let Some(c) = decide(v, now, &p) {
                actions.cuts.push(c);
                break;
            }
        }
        actions
    }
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
    let stalled = v.stalled.is_some_and(|d| d >= p.preempt_after);
    if ttfb >= p.preempt_after || stalled {
        return Some(Cut {
            start: v.start,
            at: v.pos,
        });
    }
    None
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

/// 校准切尾（切尾器的第一刀，一次性）：对已交卷且慢于最快的活段按公式各切一刀；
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
