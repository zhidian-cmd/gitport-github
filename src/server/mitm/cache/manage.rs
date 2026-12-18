//! 管：按需唤起的维修包（无常驻任务）——过期处理由取命中唤起（见 take.rs），
//! 超限淘汰由存函数通知唤起。清扫按节流唤起：距上次超 10 分钟，原子抢占只赢一个，闲时不空转。
//! 时间戳与淘汰/过期判定一律读索引表（见 index.rs），删缓存文件时同步删索引记录。

use super::store;
use crate::util::LogFn;

/// 存函数通知超限 → 管按索引时间戳删最旧，删文件同时删索引记录，删到留 1/8 余量。
pub(in crate::server::mitm) fn evict_over(host: &str, path: &str, cap: u64) {
    store::evict_if_over(host, path, cap);
}

/// 清扫周期 10 分钟：距上次超这个数才真跑一轮。
const SWEEP_INTERVAL_MS: u64 = 600_000;

static LAST_SWEEP_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 节流判定（纯函数供钉子）：从未清扫过，或距上次已满一个周期。
fn sweep_due(last_ms: u64, now_ms: u64) -> bool {
    last_ms == 0 || now_ms.saturating_sub(last_ms) >= SWEEP_INTERVAL_MS
}

/// 按需唤起一轮清扫（取的路径上调）：原子抢占，并发只赢一个，其余直接返回。
pub(in crate::server::mitm) fn sweep_if_due(log: &LogFn) {
    let now = crate::util::now_ms();
    let last = LAST_SWEEP_MS.load(std::sync::atomic::Ordering::Relaxed);
    if !sweep_due(last, now) {
        return;
    }
    // 抢占：CAS 失败 = 别的请求刚抢到，本轮它跑。
    if LAST_SWEEP_MS
        .compare_exchange(
            last,
            now,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        return;
    }
    let log2 = log.clone();
    // 清扫是整目录磁盘扫描，丢阻塞线程池，不占异步 worker。
    tokio::task::spawn_blocking(move || sweep_all(&log2));
}

/// 清扫一轮（节流唤起）：图库残留兜底 + keep 超 7 天删；资产夹层不在这里扫（超量淘汰由存入库时事件驱动唤起）。
fn sweep_all(log: &LogFn) {
    store::sweep_images();
    store::sweep_keep();
    (log)("[缓存] 后台清扫一轮完成");
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/manage.rs"]
mod manage_tests;
