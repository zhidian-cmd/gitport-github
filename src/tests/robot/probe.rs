use super::*;
use std::sync::Arc;

// 路由表未装载：测速目标为空 → 立即返回且防重入标志复位（不拨号、无网络）。
#[tokio::test]
async fn probe_resets_running_flag_when_table_empty() {
    let _g = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    route::install(vec![], Vec::new());
    assert!(route::probe_targets().is_empty(), "空表时无测速目标");
    let log: LogFn = Arc::new(|_| {});
    let report = probe_serial_domains(&log).await;
    assert!(report.contains("路由表未装载"), "{report}");
    assert!(
        !PROBE_RUNNING.load(std::sync::atomic::Ordering::SeqCst),
        "提前返回也必须复位防重入标志"
    );
    route::install(vec![], Vec::new()); // 清场
}

// memo 按延迟排序：升序、不通(0)沉底且保原序，稳定。
#[test]
fn rank_by_latency_sorts_up_and_sinks_unreachable() {
    let mk = |ip: &str, ms: u64| (ip.to_string(), ms);
    let ranked = rank_by_latency(&[
        mk("a", 300),
        mk("b", 0),   // 不通
        mk("c", 100),
        mk("d", 0),   // 不通，须在 b 之后（保原序）
        mk("e", 200),
    ]);
    assert_eq!(ranked, vec!["c", "e", "a", "b", "d"]);
    // 全 0 保原序
    let all_zero = rank_by_latency(&[mk("x", 0), mk("y", 0), mk("z", 0)]);
    assert_eq!(all_zero, vec!["x", "y", "z"]);
    // 已升序不动
    let sorted = rank_by_latency(&[mk("p", 10), mk("q", 20), mk("r", 30)]);
    assert_eq!(sorted, vec!["p", "q", "r"]);
}

// 获得执行权/释放：swap 语义与守卫复位。
#[test]
fn probe_begin_guard_roundtrip() {
    let _g = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    assert!(probe_begin(), "首次应获得执行权");
    assert!(!probe_begin(), "进行中再取应失败（防重入）");
    drop(crate::robot::probe::ProbeGuard);
    assert!(probe_begin(), "释放后应可再次获得");
    drop(crate::robot::probe::ProbeGuard);
}

// 真实拨号：对全部 IP 串发建通道，验证延迟落盘与游标清空。
#[test]
#[ignore = "真实网络：串发拨号全部节点 IP"]
fn probe_serial_domains_real_network() {
    let _g = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let log: LogFn = Arc::new(|m| println!("{m}"));
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let report = probe_serial_domains(&log).await;
        println!("{report}");
        assert!(report.contains("完成："));
    });
}
