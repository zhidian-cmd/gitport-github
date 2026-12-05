//! 智能助手：唯一速度记忆。
//! 秒针轮询：每秒扫一遍架上全部通道的只读交付计数器，滚动结算"这段字节 ÷ 这段耗时"，
//! 计时上限 1 秒——没到 1s 就干完的按实际时长补记，满 1s 没干完的按 1s 计；
//! 忙碌中的通道每秒都更新记忆，不断流就不断测。助手常驻，全场几乎不会闲。
//! 查询链：一律经通道架转问（架拼候选视图时来取）；通道不知道助手存在。
#![allow(dead_code)]

use crate::server::mitm::download::rack;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 速度样本：字节/秒 + 结算时刻。
#[derive(Clone, Copy)]
struct SpeedSample {
    bps: u64,
    at: Instant,
}

/// 单条通道的跟踪游标：上次结算点（字节位 + 时刻）。
struct Tracker {
    source: String,
    prev_bytes: u64,
    since: Instant,
}

#[derive(Default)]
struct Mem {
    /// 通道速度记忆：URL + 通道号 → 最近结算。
    chan: HashMap<(String, u64), SpeedSample>,
    /// 来源速度记忆：URL + 来源 → 最近结算（新建通道的 ECT 速度项用）。
    source: HashMap<(String, String), SpeedSample>,
    /// 在跟的忙碌通道游标。
    track: HashMap<(String, u64), Tracker>,
}

fn mem() -> &'static Mutex<Mem> {
    static M: OnceLock<Mutex<Mem>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(Mem::default()))
}

/// 结算：本段字节 ÷ 本段耗时（纯函数便于测试）；零字节不记。
fn settle(delta: u64, elapsed: Duration) -> Option<u64> {
    if delta == 0 {
        return None;
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    Some((delta as f64 / secs) as u64)
}

fn remember(g: &mut Mem, url: &str, id: u64, source: &str, bps: u64) {
    let s = SpeedSample { bps, at: Instant::now() };
    g.chan.insert((url.to_string(), id), s);
    g.source.insert((url.to_string(), source.to_string()), s);
}

/// 秒针：确保常驻（首次接线时起跑，此后不停——全场空闲也只是空转一轮）。
/// 无运行时的上下文（个别纯同步测试）不起秒针也不记账，等下次有运行时的调用再起。
pub(crate) fn ensure_started() {
    static START: OnceLock<()> = OnceLock::new();
    if START.get().is_some() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    rt.spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tick();
        }
    });
    let _ = START.set(());
}

/// 一轮巡检：忙碌通道滚动结算（每秒都更新记忆）；刚收工的按实际时长补记尾段。
fn tick() {
    let rows = rack::watch_scan();
    let mut g = mem().lock().unwrap();
    // ① 忙碌行滚动结算。
    for row in &rows {
        if !row.busy {
            continue;
        }
        let cur = row.counter.load(Ordering::Relaxed);
        let k = (row.url.clone(), row.id);
        // 先在游标借用内结清账面，出借用后再写记忆（借用不跨 remember）。
        let mut fresh: Option<u64> = None;
        match g.track.get_mut(&k) {
            None => {
                // 新忙碌：从当前字节位起算（通道可复用，计数是累计值）。
                g.track.insert(
                    k,
                    Tracker { source: row.source.clone(), prev_bytes: cur, since: Instant::now() },
                );
            }
            Some(t) => {
                let delta = cur.saturating_sub(t.prev_bytes);
                let elapsed = t.since.elapsed();
                if delta > 0 {
                    // 结算滞后（系统卡顿）时按实际时长计，速度不虚高。
                    fresh = settle(delta, elapsed);
                    t.prev_bytes = cur;
                    t.since = Instant::now();
                } else if elapsed >= Duration::from_secs(1) {
                    // 忙满 1s 零字节：如实报 0（忙碌通道过 1s 就给速度——
                    // 不报的话头快体慢的腿永远"没速度"，竞速等它等到死）。
                    fresh = Some(0);
                    t.since = Instant::now();
                }
            }
        }
        if let Some(bps) = fresh {
            remember(&mut g, &row.url, row.id, &row.source, bps);
        }
    }
    // ② 收工行尾段补记：跟踪表里有、本轮已不在忙碌行里的（转空闲或除名）。
    let busy_keys: HashSet<(String, u64)> =
        rows.iter().filter(|r| r.busy).map(|r| (r.url.clone(), r.id)).collect();
    let done: Vec<(String, u64)> =
        g.track.keys().filter(|k| !busy_keys.contains(k)).cloned().collect();
    for k in done {
        if let Some(t) = g.track.remove(&k) {
            let counter = rows
                .iter()
                .find(|r| r.url == k.0 && r.id == k.1)
                .map(|r| r.counter.load(Ordering::Relaxed));
            if let Some(cur) = counter {
                let delta = cur.saturating_sub(t.prev_bytes);
                // 干完那发的实际时长结算（1s 没到也计——用户规则）。
                if let Some(bps) = settle(delta, t.since.elapsed()) {
                    remember(&mut g, &k.0, k.1, &t.source, bps);
                }
            }
        }
    }
}

/// 查通道速度（架拼候选视图时转问）。
pub(crate) fn chan_speed(url: &str, id: u64) -> Option<u64> {
    ensure_started();
    mem().lock().unwrap().chan.get(&(url.to_string(), id)).map(|s| s.bps)
}

/// 查来源速度（新建通道的 ECT 速度项；架转问）。
pub(crate) fn source_speed(url: &str, source: &str) -> Option<u64> {
    ensure_started();
    mem().lock().unwrap().source.get(&(url.to_string(), source.to_string())).map(|s| s.bps)
}

/// 干完即结：按实际时长补记（1s 没到也计——用户规则）。竞速腿的行被任务
/// 攥在手里，②的收工扫尾看不见它，收工时自己来报。
pub(crate) fn note_done(url: &str, id: u64, source: &str, bytes: u64, elapsed: Duration) {
    ensure_started();
    if let Some(bps) = settle(bytes, elapsed) {
        let mut g = mem().lock().unwrap();
        remember(&mut g, url, id, source, bps);
    }
}

/// 会话收尸：清该 URL 的全部速度记忆与跟踪游标。
pub(crate) fn forget(url: &str) {
    let mut g = mem().lock().unwrap();
    g.chan.retain(|(u, _), _| u != url);
    g.source.retain(|(u, _), _| u != url);
    g.track.retain(|(u, _), _| u != url);
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/speedman.rs"]
mod tests;
