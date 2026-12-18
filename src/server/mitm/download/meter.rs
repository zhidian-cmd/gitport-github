//! 通道测速时间轴：每条通道（一次连接跑数据）一条轴，帧到达即记 (时刻, 字节数)。
//! 片结束封板转只读；只在本地使用，全局自增号只供日志区分。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Meter {
    /// 全局测速轴号。
    pub(crate) id: u64,
    /// 开表时刻（连接开始跑数据）。
    t0: Instant,
    samples: Mutex<Vec<(Instant, u64)>>,
    done: AtomicBool,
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

    /// 是否已有采样（首帧已到 = 过爬坡期，读预算切自适应档）。
    pub(crate) fn has_samples(&self) -> bool {
        !self.samples.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// 首帧延迟 ms（首采样时刻 − 开表时刻）；无采样 = None。
    pub(crate) fn first_frame_ms(&self) -> Option<u64> {
        let s = self.samples.lock().unwrap_or_else(|e| e.into_inner());
        s.first().map(|(t, _)| (*t - self.t0).as_millis() as u64)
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
}

/// 开一条新的测速轴，拿全局轴号。
pub(crate) fn open() -> Arc<Meter> {
    Arc::new(Meter {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        t0: Instant::now(),
        samples: Mutex::new(Vec::new()),
        done: AtomicBool::new(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robust_rate_resists_outlier_frames() {
        let base = Instant::now();
        let at = |ms_ago: u64| base - Duration::from_millis(ms_ago);
        let m = Meter {
            id: 99,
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
        };
        let (med, _iqr) = m.robust_rate();
        assert!(
            (med - 10.0).abs() < 2.0,
            "中位速率应锚在 100B/10ms=10B/ms, 得 {med}（离群 50000B/ms 不得撬动）"
        );
    }

    #[test]
    fn read_budget_scales_with_rhythm_and_caps() {
        let base = Instant::now();
        let at = |ms_ago: u64| base - Duration::from_millis(ms_ago);
        // 无样本（TTFB 期）→ 按 cap 给足耐心
        let cold = Meter {
            id: 96,
            t0: base,
            samples: Mutex::new(Vec::new()),
            done: AtomicBool::new(false),
        };
        assert_eq!(
            cold.read_budget(8.0, Duration::from_secs(2), Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        // 慢节奏 600ms → 600×8=4800ms（夹在下限 2s 与上限 30s 之间）
        let slow = Meter {
            id: 95,
            t0: at(2400),
            samples: Mutex::new(vec![
                (at(2400), 100),
                (at(1800), 100),
                (at(1200), 100),
                (at(600), 100),
            ]),
            done: AtomicBool::new(false),
        };
        assert_eq!(
            slow.read_budget(8.0, Duration::from_secs(2), Duration::from_secs(30)),
            Duration::from_millis(4800)
        );
    }
}
