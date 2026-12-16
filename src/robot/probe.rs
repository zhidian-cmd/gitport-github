//! IP 串发测速：全部节点 IP 串发建通道，建连耗时即延迟；latency 落盘 routes.json 并清游标。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use super::hands::{self as dial, clear_cursors};
use crate::robot::route;
use crate::util::{lock, LogFn};

pub static PROBE_RUNNING: AtomicBool = AtomicBool::new(false);

static REPORT: Mutex<Option<String>> = Mutex::new(None);

pub fn set_probe_report(r: Option<String>) {
    *lock(&REPORT) = r;
}

pub fn probe_report() -> Option<String> {
    lock(&REPORT).clone()
}

/// 防重入守卫：panic/提前返回也复位。
pub struct ProbeGuard;
impl Drop for ProbeGuard {
    fn drop(&mut self) {
        PROBE_RUNNING.store(false, Ordering::SeqCst);
    }
}

/// 获得执行权；false = 已有测速在跑。
pub fn probe_begin() -> bool {
    !PROBE_RUNNING.swap(true, Ordering::SeqCst)
}

/// 串发建通道（TCP+TLS，建完即断）→ 写 latency → 落盘 routes.json + 清游标；前置 probe_begin() 为 true。
pub async fn probe_serial_domains(log: &LogFn) -> String {
    // ech 节点跳过：无 SNI 探针对 CF 系边缘必败（CF 拒无 SNI 连接），测了必报不通。
    let all = route::probe_targets();
    let skipped = all.iter().filter(|t| t.ech.is_some()).count();
    let targets: Vec<_> = all.into_iter().filter(|t| t.ech.is_none()).collect();
    if targets.is_empty() {
        return "路由表未装载，无 IP 可测".into();
    }
    (log)(&format!(
        "[IP 测速] 开始：{} 个 IP{}",
        targets.len(),
        if skipped > 0 {
            format!("，跳过 {skipped} 个 ech 节点(无 SNI 探不通)")
        } else {
            String::new()
        }
    ));
    let mut rows = Vec::with_capacity(targets.len());
    let mut ok = 0usize;
    let mut fail = 0usize;
    for t in &targets {
        // 计时起点在拿到闸门名额后；排队不计入延迟。
        match dial::dial_one_timed(&t.ip, true).await {
            Ok((_conn, ms, queued_ms)) => {
                if queued_ms >= 50 {
                    (log)(&format!(
                        "[IP 测速] {} 闸门排队 {queued_ms}ms(不计入延迟)",
                        t.ip
                    ));
                }
                route::set_latency(&t.ip, ms);
                ok += 1;
                rows.push(format!("{} 通，{}ms", t.ip, ms));
                (log)(&format!("[IP 测速] {} 通，{}ms", t.ip, ms));
            }
            Err(e) => {
                route::set_latency(&t.ip, 0);
                fail += 1;
                rows.push(format!("{} 不通（{e}）", t.ip));
                (log)(&format!("[IP 测速] {} 不通（{e}）", t.ip));
            }
        }
    }
    save_results();
    let summary = format!(
        "完成：{ok} 通 / {fail} 不通；latency 已写 routes.json，游标已清空"
    );
    (log)(&format!("[IP 测速] {summary}"));
    format!(
        "IP 串发测速报告（{} 个 IP）\n{}\n{summary}",
        targets.len(),
        rows.join("\n")
    )
}

/// 远程种子重建后的自动测速：走同一套守卫，跑完写报告。
/// 在 tokio runtime 内 spawn；返回是否真正获得执行权。
pub fn auto_probe_after_rebuild(log: LogFn) -> bool {
    if !probe_begin() {
        return false;
    }
    tokio::spawn(async move {
        let _done = ProbeGuard;
        let report = probe_serial_domains(&log).await;
        set_probe_report(Some(report));
    });
    true
}

/// 测速结果落盘：latency 回流 routes.json，游标全清（内存 + settings.json）。
fn save_results() {
    clear_cursors(); // 先清内存表，否则下次拨号又写回磁盘
    crate::robot::route_store::save_routes_now();
    crate::settings::set_last_ips(Vec::new());
}

#[cfg(test)]
#[path = "../tests/robot/probe.rs"]
mod tests;
