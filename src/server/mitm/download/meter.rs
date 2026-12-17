//! 通道测速时间轴：每条 h1.1 通道（一次连接跑数据）一条轴，帧到达即记 (时刻, 字节数)。
//! 键 = 全局自增通道号（永不复用），来源只是轴上标签——多源多通道互不踩：
//! 一源开 M 条通道 = M 条独立轴，同标签不同号；聚合靠查询按标签过滤，存储层永不混。
//! 单写者（仅本通道帧循环 append）+ 互斥快照读；片结束封板转只读，不删不重置，历史可查。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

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

    /// 摘要：(首帧延迟 ms, 总字节, 帧数, 总耗时 ms)；无采样 = None。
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
}
