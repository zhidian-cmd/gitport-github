//! 管：按需唤起的维修包（无常驻任务）。取命中时顺手判过期——过期的唤起存的续期
//! （图库）或删除（首页，见 take.rs）；清扫按节流唤起（距上次超 10 分钟，原子抢占
//! 只赢一个，闲时不空转）。

use super::store;
use crate::util::LogFn;

/// 清扫周期：10 分钟。取的路径上发现距上次超这个数才真跑一轮。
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

/// 接口二：资产夹层超量淘汰（存入库超量时唤起）——按时间戳从最旧删到留 1/8 余量。
/// 同步执行：只在跨阈值那一刻发生一次，频率低、无并发竞态。
pub(in crate::server::mitm) fn evict_shelf(dir: &std::path::Path, cap: u64) {
    store::evict_if_over(dir, cap);
}

/// 清扫一轮（节流唤起）：图库残留兜底（时间戳超 24h+7 天）+ keep 超 7 天删。
/// 资产夹层不在这里扫——超量淘汰已由存入库时事件驱动唤起（接口二）。
fn sweep_all(log: &LogFn) {
    store::sweep_images();
    store::sweep_keep();
    (log)("[缓存] 后台清扫一轮完成");
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/manage.rs"]
mod manage_tests;
