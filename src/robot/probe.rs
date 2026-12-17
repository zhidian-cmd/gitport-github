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
    // memo 表外镜像：按 SNI=host 测每个候选 IP 的延迟，按延迟升序重排候选表；
    // 不通(0)沉底、原序稳定。memo_put 变化才落盘，ips 节点表序一律不动。
    sort_memo_by_latency(log).await;
    save_results();
    let summary = format!(
        "完成：{ok} 通 / {fail} 不通；latency 已写 routes.json，memo 已按延迟排序，游标已清空"
    );
    (log)(&format!("[IP 测速] {summary}"));
    format!(
        "IP 串发测速报告（{} 个 IP）\n{}\n{summary}",
        targets.len(),
        rows.join("\n")
    )
}

/// 对每个 memo host 的候选 IP 按 SNI=host 计时探测，按延迟升序重排写回（不通沉底、原序稳定）。
async fn sort_memo_by_latency(log: &LogFn) {
    use crate::robot::route_store::{memo_hosts, memo_ips, memo_put};
    let hosts = memo_hosts();
    for host in hosts {
        let ips = memo_ips(&host);
        if ips.len() < 2 {
            continue; // 单 IP 无需排序，仍保留（不被漏测，只是不重排）
        }
        let mut measured: Vec<(String, u64)> = Vec::with_capacity(ips.len());
        for ip in &ips {
            match dial::dial_one_sni_ms(ip, &host).await {
                Ok(ms) => measured.push((ip.clone(), ms)),
                Err(_) => measured.push((ip.clone(), 0)), // 不通沉底
            }
        }
        let ranked = rank_by_latency(&measured);
        let detail: Vec<String> = measured
            .iter()
            .map(|(ip, ms)| {
                if *ms == 0 {
                    format!("{ip} 不通")
                } else {
                    format!("{ip} {ms}ms")
                }
            })
            .collect();
        (log)(&format!(
            "[IP 测速] memo[{host}] 按延迟排序: {}",
            detail.join(", ")
        ));
        memo_put(&host, ranked);
    }
}

/// 按延迟升序稳定排序：0（不通/未测）垫底且保持原序。
fn rank_by_latency(measured: &[(String, u64)]) -> Vec<String> {
    let mut v: Vec<(String, u64)> = measured.to_vec();
    v.sort_by_key(|(_, ms)| if *ms == 0 { u64::MAX } else { *ms });
    v.into_iter().map(|(ip, _)| ip).collect()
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
