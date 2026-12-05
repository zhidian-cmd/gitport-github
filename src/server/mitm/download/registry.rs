//! 注册表：带 Range 资产的 URL 事实登记——总长、首片状态、交付覆盖账、最后活动。
//! 键 = 去掉 Range 的完整 URL；触发创建的必定是第一片（客户端探大小那发）。
//! 纯内存登记，不联网；谁的数据谁独占，别人只问不许翻。
//! 收尸归门：交付覆盖盖满 = 下载事件完成当场清；无完成信号的残局超时清。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 登记上限：超了先清超时残局，还满才全清（收尸正常跑时到不了这）。
const CAP: usize = 256;

struct Entry {
    /// 对象总长（第一片响应 Content-Range 抄来；未知 None，后续片可补）。
    total: Option<u64>,
    /// 首片竞速是否已发起（true = 后续片直接进调度，不再建队）。
    raced: bool,
    /// 已交付区间（升序合并态）：精准收尸判据——盖满 [0,总长) 即下载完成。
    covered: Vec<(u64, u64)>,
    /// 最后活动时刻（片进门/片结算刷新）：兜底收尸判据。
    touched: Instant,
}

fn table() -> &'static Mutex<HashMap<String, Entry>> {
    static T: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 登记一笔：URL 首次带 Range 到达时调用。
/// 返回 true = 这是首片（调用方要建队竞速）；false = 已登记过的后续片。
/// 首片顺手把响应抄来的总长记上；总长未知记 None。
pub(crate) fn register(url: &str, total: Option<u64>) -> bool {
    let mut g = table().lock().unwrap();
    if g.len() >= CAP {
        // 上限先清超时残局（收尸正常跑时到不了这）；仍满才全清。
        let now = Instant::now();
        g.retain(|_, e| now.duration_since(e.touched) < Duration::from_secs(10));
        if g.len() >= CAP {
            g.clear();
        }
    }
    match g.get_mut(url) {
        Some(e) => {
            if e.total.is_none() {
                e.total = total;
            }
            e.touched = Instant::now();
            false
        }
        None => {
            g.insert(
                url.to_string(),
                Entry {
                    total,
                    raced: false,
                    covered: Vec::new(),
                    touched: Instant::now(),
                },
            );
            true
        }
    }
}

/// 首片竞速已发起（门在竞速组织完/放弃后置位；此后同 URL 不再建队）。
pub(crate) fn mark_raced(url: &str) {
    if let Some(e) = table().lock().unwrap().get_mut(url) {
        e.raced = true;
    }
}

/// 该 URL 的首片竞速是否已发起过。
pub(crate) fn raced(url: &str) -> bool {
    table().lock().unwrap().get(url).is_some_and(|e| e.raced)
}

/// 补记总长（后续片响应抄到总长时；已有值不覆盖）。
pub(crate) fn note_total(url: &str, total: u64) {
    let mut g = table().lock().unwrap();
    if let Some(e) = g.get_mut(url) {
        if e.total.is_none() {
            e.total = Some(total);
        }
    }
}

/// 查总长。
pub(crate) fn total_of(url: &str) -> Option<u64> {
    table().lock().unwrap().get(url).and_then(|e| e.total)
}

/// 交付覆盖记账：本片区间 [start,end] 拼进合并态覆盖集。
/// 返回 true = 总长已知且覆盖已盖满 [0,总长) —— 下载事件完成，当场收尸。
pub(crate) fn note_delivered(url: &str, start: u64, end: u64) -> bool {
    let mut g = table().lock().unwrap();
    let Some(e) = g.get_mut(url) else { return false };
    e.touched = Instant::now();
    cover_add(&mut e.covered, start, end);
    covers_all(&e.covered, e.total)
}

/// 兜底收尸候选：超时无活动的 url 清单（锁内快照；活性复核归调用方）。
pub(crate) fn stale_sessions(timeout: Duration) -> Vec<String> {
    let g = table().lock().unwrap();
    let now = Instant::now();
    g.iter()
        .filter(|(_, e)| now.duration_since(e.touched) >= timeout)
        .map(|(u, _)| u.clone())
        .collect()
}

/// 会话除名（收尸三处同清之一）。
pub(crate) fn retire(url: &str) {
    table().lock().unwrap().remove(url);
}

/// 区间并入合并态覆盖集（排序 + 相邻/重叠合并）。
fn cover_add(covered: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    covered.push((start, end));
    covered.sort_by_key(|(s, _)| *s);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(covered.len());
    for (s, e) in covered.drain(..) {
        match merged.last_mut() {
            Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    *covered = merged;
}

/// 覆盖是否盖满 [0,总长)：单段且起点 0、终点 ≥ 总长-1。
fn covers_all(covered: &[(u64, u64)], total: Option<u64>) -> bool {
    let Some(total) = total else { return false };
    if total == 0 {
        return false;
    }
    covered.len() == 1 && covered[0].0 == 0 && covered[0].1 >= total - 1
}

/// 只读快照（全局谁都能看原则）：URL → 总长，按 URL 排序。
pub(crate) fn snapshot() -> Vec<(String, Option<u64>)> {
    let g = table().lock().unwrap();
    let mut out: Vec<(String, Option<u64>)> =
        g.iter().map(|(k, e)| (k.clone(), e.total)).collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/registry.rs"]
mod tests;
