//! 切尾器（④）：自带账本的机器人——节奏（500ms 一拍）、校准一次性、重拨冷却、摘出名册。
//! 每通道一条独立时间线，评估拍逐通道对表（等效每通道独立切尾）：
//! 派出 → 爬坡预算 2.5s（等首帧，爬坡不计入测速窗）→ 首帧起 500ms 测速窗 → 出速度。
//! 最长等待 2.5 + 0.5 = 3s 定一个通道的生死。慢不切："到底慢不慢"没有派发器的
//! ECT 判断得准，慢通道由在途字节/振荡惩罚打分天然排后。
//! 职责三条：
//! 1. 爬坡超时：2.5s 还没首帧 → 整段让出 + 摘出该通道。
//! 2. 故障切尾：首帧后 2s 没字节 → 尾巴让出 + 摘出该通道（至多一刀，切完待机到下一拍）。
//! 3. 看门狗：首帧后 1s 没收到包（中途堵塞）→ 通知 crew 重拨该镜像（每通道冷却防风暴）。
//! 本模块只出决策（Actions），切与重拨由派发器照单执行。
use super::merge::CutView;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// 时间线：爬坡预算 2.5s；首帧后 2s 没字节 = 故障；首帧后 1s 没包 = 看门狗；
/// 重拨冷却 10s；评估 500ms 一拍。
pub(super) struct Policy {
    ttfb_timeout: Duration,
    stall_after: Duration,
    watchdog_stall: Duration,
    redial_cooldown: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            ttfb_timeout: Duration::from_millis(2500),
            stall_after: Duration::from_secs(2),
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
    /// 测速没产出（爬坡超时/中途故障）的通道 key：请出面板候选，片尾转补发。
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
    /// 校准切已落地：之后慢不切，刀只认故障。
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

    /// 通道是否已被摘出（测速没产出/中途故障）。
    pub(super) fn is_dropped(&self, owner: &str) -> bool {
        self.dropped.contains(owner)
    }

    /// 一拍评估（内部 500ms 节奏）：逐通道对各自的时间线——
    /// 爬坡超时 2.5s / 中途故障 2s / 看门狗 1s 重拨 / 校准切（≥2 通道交卷后一次性）。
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

        // 逐通道对时间线：故障 = 切尾 + 摘出（爬坡超时/中途堵塞各按各的判据）。
        for v in views {
            if v.done || self.dropped.contains(&v.owner) {
                continue;
            }
            let Some(at) = fault_at(v, now, &p) else {
                continue;
            };
            self.dropped.insert(v.owner.clone());
            actions.drop_channels.push(v.owner.clone());
            // 校准切可能已给同段排了刀，别重复动。
            if actions.cuts.iter().any(|c| c.start == v.start) {
                continue;
            }
            actions.cuts.push(Cut {
                start: v.start,
                at,
            });
        }

        // 看门狗：首帧后 1s 没收到包（中途堵塞）→ 重拨备胎；爬坡阶段不叫（2.5s 预算罩着）。
        for v in views {
            if v.done || v.first_at.is_none() || self.dropped.contains(&v.owner) {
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

        // 校准切（一次性）：≥2 通道交卷（各自首帧起 500ms 窗落定）才比得出差距，
        // 慢于最快的按公式各切一刀；切完锁死，之后慢不切。
        if !self.calibrated {
            let measured: Vec<&CutView> = views.iter().filter(|v| v.rate.is_some()).collect();
            if measured.len() >= 2 {
                let fastest = measured
                    .iter()
                    .filter_map(|v| v.rate)
                    .fold(0.0f64, f64::max);
                let p_sec = measured
                    .iter()
                    .find(|v| v.rate == Some(fastest))
                    .map(|v| v.ramp as f64 / 1000.0)
                    .unwrap_or(0.0);
                actions.cuts = calibration_cuts(views, fastest, p_sec);
                self.calibrated = true;
            }
        }
        actions
    }
}

/// 看门狗判决：首帧后 1s 没收到包、且不在重拨冷却期内 → 该叫 crew 重拨一次。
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

/// 单段故障判决（每通道自己的时间线）：
/// * 爬坡中（无首帧）：2.5s 预算耗尽仍无首帧 = 超时 → 刀口 = 当前进度（整段让出）。
/// * 传输中（有首帧）：2s 没字节 = 中途堵塞 → 刀口 = 当前进度。
/// 两种故障都伴随摘出。慢不切。
pub(crate) fn fault_at(v: &CutView, now: Instant, p: &Policy) -> Option<u64> {
    if v.done || v.cut {
        return None;
    }
    if v.end.saturating_sub(v.pos) == 0 {
        return None;
    }
    match v.first_at {
        None => (now.saturating_duration_since(v.begin) >= p.ttfb_timeout).then_some(v.pos),
        Some(_) => v
            .stalled
            .is_some_and(|d| d >= p.stall_after)
            .then_some(v.pos),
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
