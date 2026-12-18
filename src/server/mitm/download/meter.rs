//! 通道测速时间轴：每条 h1.1 通道（一次连接跑数据）一条轴，帧到达即记 (时刻, 字节数)。
//! 键 = 全局自增通道号（永不复用），来源只是轴上标签——多源多通道互不踩：
//! 一源开 M 条通道 = M 条独立轴，同标签不同号；聚合靠查询按标签过滤，存储层永不混。
//! 单写者（仅本通道帧循环 append）+ 互斥快照读；片结束封板转只读，不删不重置，历史可查。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Meter {
    /// 全局通道号。
    pub(crate) id: u64,
    /// 来源标签（host / 直连 IP），查询层聚合用。
    pub(crate) label: String,
    /// 开表时刻（连接开始跑数据）。
    pub(crate) t0: Instant,
    samples: Mutex<Vec<(Instant, u64)>>,
    done: AtomicBool,
    /// 火警烙印：触发原因（首个生效）。外部线程可查，时间轴死后有据。
    alarm: Mutex<Option<String>>,
}

impl Meter {
    /// 帧到达：记 (到达时刻, 数据包大小)。仅本通道帧循环调用（单写者）；封板后忽略。
    pub(crate) fn record(&self, n: u64) {
        if self.done.load(Ordering::Relaxed) {
            return;
        }
        self.samples
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((Instant::now(), n));
    }

    /// 封板：片完成，轴转只读。
    pub(crate) fn seal(&self) {
        self.done.store(true, Ordering::Relaxed);
    }

    /// 快照：(开表时刻, 是否封板, 全部采样)。
    pub(crate) fn timeline(&self) -> (Instant, bool, Vec<(Instant, u64)>) {
        (
            self.t0,
            self.done.load(Ordering::Relaxed),
            self.samples.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        )
    }

    /// 是否已有采样（首帧已到 = 过爬坡期，读预算切自适应档）。
    pub(crate) fn has_samples(&self) -> bool {
        !self.samples.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// 首帧延迟 ms（首采样时刻 − 开表时刻）；无采样 = None。
    pub(crate) fn first_frame_ms(&self) -> Option<u64> {
        let s = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        s.first().map(|(t, _)| (*t - self.t0).as_millis() as u64)
    }

    /// 摘要：(首帧延迟 ms, 总字节, 帧数, 总耗时 ms)；无采样 = None。
    #[allow(dead_code)] // 测速工具预留：时间轴摘要查询
    pub(crate) fn summary(&self) -> Option<(u64, u64, usize, u64)> {
        let s = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        if s.is_empty() {
            return None;
        }
        let first_ms = (s[0].0 - self.t0).as_millis() as u64;
        let total: u64 = s.iter().map(|(_, n)| n).sum();
        let total_ms = (s[s.len() - 1].0 - self.t0).as_millis() as u64;
        Some((first_ms, total, s.len(), total_ms))
    }

    /// 间隙序列：相邻采样的 (间隔, 该间隔交付的字节)。停顿原样显形——合并不藏间隙。
    pub(crate) fn gaps(&self) -> Vec<(Duration, u64)> {
        self.samples
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .windows(2)
            .map(|w| (w[1].0 - w[0].0, w[1].1))
            .collect()
    }

    /// 鲁棒速率 (B/ms)：逐帧速率（帧字节÷前置间隙）的中位数 + IQR——特大数据包/长间隙撬不动中位数；
    /// 有效速率样本 < 3 退化为 总字节÷总时长（IQR 记 0）。
    pub(crate) fn robust_rate(&self) -> (f64, f64) {
        let s = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        if s.len() < 2 {
            return (0.0, 0.0);
        }
        let mut rates: Vec<f64> = s
            .windows(2)
            .filter_map(|w| {
                let ms = (w[1].0 - w[0].0).as_secs_f64() * 1000.0;
                (ms > 0.0).then_some(w[1].1 as f64 / ms)
            })
            .collect();
        if rates.len() >= 3 {
            rates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let q = |p: f64| rates[((rates.len() - 1) as f64 * p).round() as usize];
            let med = q(0.5);
            return (med, q(0.75) - q(0.25));
        }
        let total: u64 = s.iter().map(|(_, n)| n).sum();
        let ms = (s[s.len() - 1].0 - s[0].0).as_secs_f64() * 1000.0;
        (if ms > 0.0 { total as f64 / ms } else { 0.0 }, 0.0)
    }

    /// 超时未交付：now − 最后采样 > max(中位间隙×k, 硬下限)。自校准基线——慢通道中位间隙大，不误杀。
    pub(crate) fn overdue(&self, now: Instant, k: f64, floor: Duration) -> bool {
        let s = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        let last = s.last().map(|(t, _)| *t).unwrap_or(self.t0);
        let silence = now.saturating_duration_since(last);
        let mut g: Vec<Duration> = s.windows(2).map(|w| w[1].0 - w[0].0).collect();
        g.sort();
        let baseline = if g.is_empty() { None } else { Some(g[g.len() / 2]) };
        let limit = baseline.map_or(floor, |b| b.mul_f64(k).max(floor));
        silence > limit
    }

    /// 自适应读帧预算：max(中位间隙×k, 下限)，封顶 cap；无节奏样本（TTFB 期）按 cap 给足耐心。
    pub(crate) fn read_budget(&self, k: f64, floor: Duration, cap: Duration) -> Duration {
        let s = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        if s.len() < 2 {
            return cap;
        }
        let mut g: Vec<Duration> = s.windows(2).map(|w| w[1].0 - w[0].0).collect();
        g.sort();
        g[g.len() / 2].mul_f64(k).clamp(floor, cap)
    }

    /// 火警：烙下触发原因（首个生效）。调用方随即自毁处理。
    pub(crate) fn fire_alarm(&self, reason: &str) {
        let mut a = self.alarm.lock().unwrap_or_else(|e| e.into_inner());
        if a.is_none() {
            *a = Some(reason.to_string());
        }
    }

    /// 外部线程查警报：Some(原因) = 该通道异常已定案。
    #[allow(dead_code)] // 测速工具预留：警报查询
    pub(crate) fn alarm_reason(&self) -> Option<String> {
        self.alarm.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

static METERS: OnceLock<Mutex<HashMap<u64, Arc<Meter>>>> = OnceLock::new();

fn meters() -> &'static Mutex<HashMap<u64, Arc<Meter>>> {
    METERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 片开始（连接开始跑数据）时开表，拿全局通道号。
pub(crate) fn open(label: &str) -> Arc<Meter> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let m = Arc::new(Meter {
        id,
        label: label.to_string(),
        t0: Instant::now(),
        samples: Mutex::new(Vec::new()),
        done: AtomicBool::new(false),
        alarm: Mutex::new(None),
    });
    meters()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, Arc::clone(&m));
    m
}

/// 丢弃未跑数据的跳转腿开表（零采样，直接摘除不留孤儿轴）。
pub(crate) fn discard(m: &Arc<Meter>) {
    meters()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&m.id);
}

/// 按通道号取轴（第一手查询：速度/间隙现算用）。
pub(crate) fn get(id: u64) -> Option<Arc<Meter>> {
    meters()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned()
}

/// 外部线程查询：按通道号取 (来源标签, 开表时刻, 是否封板, 全部采样)。
pub(crate) fn timeline(id: u64) -> Option<(String, Instant, bool, Vec<(Instant, u64)>)> {
    let m = meters()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)?
        .clone();
    let (t0, done, s) = m.timeline();
    Some((m.label.clone(), t0, done, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeline_records_frames_and_seals() {
        let m = open("测试源");
        m.record(100);
        m.record(200);
        m.seal();
        m.record(300); // 封板后忽略：轴只读
        let (label, _t0, done, s) = timeline(m.id).expect("注册表里有这条轴");
        assert_eq!(label, "测试源");
        assert!(done);
        assert_eq!(s.len(), 2, "封板后的 record 不入轴");
        assert_eq!(s.iter().map(|(_, n)| n).sum::<u64>(), 300);
        let (first_ms, total, frames, total_ms) = m.summary().expect("有采样必有摘要");
        assert_eq!(total, 300);
        assert_eq!(frames, 2);
        assert!(first_ms < 1000 && total_ms < 1000, "测试内即时记录,毫秒级");
    }

    #[test]
    fn channel_ids_are_unique_and_same_label_axes_isolated() {
        let a = open("源A");
        let b = open("源A"); // 同来源第二条通道：同标签不同号，两条轴互不踩
        assert_ne!(a.id, b.id);
        b.record(50);
        let (_, _, s_a) = a.timeline();
        let (_, _, s_b) = b.timeline();
        assert!(s_a.is_empty() && s_b.len() == 1, "同标签两条轴的数据必须隔离");
    }

    #[test]
    fn robust_rate_resists_outlier_frames() {
        let base = Instant::now();
        let at = |ms_ago: u64| base - Duration::from_millis(ms_ago);
        let m = Meter {
            id: 99,
            label: "离群测试".into(),
            t0: at(600),
            samples: Mutex::new(vec![
                (at(600), 100),
                (at(590), 100),
                (at(90), 100),   // 500ms 停顿（离群间隙）
                (at(80), 100),
                (at(79), 50000), // 特大包（离群速率 50000B/ms）
                (at(69), 100),
            ]),
            done: AtomicBool::new(false),
            alarm: Mutex::new(None),
        };
        let (med, _iqr) = m.robust_rate();
        assert!(
            (med - 10.0).abs() < 2.0,
            "中位速率应锚在 100B/10ms=10B/ms, 得 {med}（离群 50000B/ms 不得撬动）"
        );
        let g = m.gaps();
        assert_eq!(g.len(), 5);
        assert_eq!(g[1].0, Duration::from_millis(500), "停顿间隙原样显形");
    }

    #[test]
    fn read_budget_scales_with_rhythm_and_caps() {
        let base = Instant::now();
        let at = |ms_ago: u64| base - Duration::from_millis(ms_ago);
        // 无样本（TTFB 期）→ 按 cap 给足耐心
        let cold = Meter {
            id: 96,
            label: "冷".into(),
            t0: base,
            samples: Mutex::new(Vec::new()),
            done: AtomicBool::new(false),
            alarm: Mutex::new(None),
        };
        assert_eq!(cold.read_budget(8.0, Duration::from_secs(2), Duration::from_secs(30)), Duration::from_secs(30));
        // 慢节奏 600ms → 600×8=4800ms（夹在下限 2s 与上限 30s 之间）
        let slow = Meter {
            id: 95,
            label: "慢".into(),
            t0: at(2400),
            samples: Mutex::new(vec![
                (at(2400), 100),
                (at(1800), 100),
                (at(1200), 100),
                (at(600), 100),
            ]),
            done: AtomicBool::new(false),
            alarm: Mutex::new(None),
        };
        assert_eq!(slow.read_budget(8.0, Duration::from_secs(2), Duration::from_secs(30)), Duration::from_millis(4800));
    }

    #[test]
    fn fire_alarm_records_first_reason_only() {
        let m = open("警报测试");
        assert_eq!(m.alarm_reason(), None);
        m.fire_alarm("第一次原因");
        m.fire_alarm("第二次不应覆盖");
        assert_eq!(m.alarm_reason().as_deref(), Some("第一次原因"));
    }

    #[test]
    fn overdue_uses_selfcalibrated_baseline_with_floor() {
        let base = Instant::now();
        let at = |ms_ago: u64| base - Duration::from_millis(ms_ago);
        // 慢通道：600ms 间隙是它的正常节奏
        let slow = Meter {
            id: 98,
            label: "慢".into(),
            t0: at(2400),
            samples: Mutex::new(vec![
                (at(2400), 100),
                (at(1800), 100),
                (at(1200), 100),
                (at(600), 100),
            ]),
            done: AtomicBool::new(false),
            alarm: Mutex::new(None),
        };
        assert!(
            !slow.overdue(base, 2.0, Duration::from_millis(50)),
            "600ms < 中位600ms×2, 正常节奏不误杀"
        );
        assert!(slow.overdue(base, 0.5, Duration::from_millis(50)), "k 收紧后超限");
        // 快通道：10ms 节奏，硬下限兜底
        let fast = Meter {
            id: 97,
            label: "快".into(),
            t0: at(60),
            samples: Mutex::new(vec![
                (at(60), 100),
                (at(50), 100),
                (at(40), 100),
                (at(30), 100),
            ]),
            done: AtomicBool::new(false),
            alarm: Mutex::new(None),
        };
        assert!(!fast.overdue(base, 2.0, Duration::from_millis(50)));
        assert!(
            fast.overdue(base, 2.0, Duration::from_millis(20)),
            "沉默 30ms > max(中位10×2, 下限20)"
        );
    }
}
