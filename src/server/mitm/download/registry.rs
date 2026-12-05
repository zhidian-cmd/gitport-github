//! 注册表：带 Range 资产的 URL 事实登记——总长、首片状态。
//! 键 = 去掉 Range 的完整 URL；触发创建的必定是第一片（客户端探大小那发）。
//! 纯内存登记，不联网；谁的数据谁独占，别人只问不许翻。
//! 下载门接线前豁免暂未使用（先落积木后接线的既定节奏）。
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// 登记上限：超了全清（同下载门 gate 的清法，防长驻内存慢漏）。
const CAP: usize = 256;

struct Entry {
    /// 对象总长（第一片响应 Content-Range 抄来；未知 None，后续片可补）。
    total: Option<u64>,
    /// 首片竞速是否已发起（true = 后续片直接进调度，不再建队）。
    raced: bool,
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
        g.clear();
    }
    match g.get_mut(url) {
        Some(e) => {
            if e.total.is_none() {
                e.total = total;
            }
            false
        }
        None => {
            g.insert(url.to_string(), Entry { total, raced: false });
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
