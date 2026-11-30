//! 建连机器人：拨号搭建是这里唯一的活。角色分工：通道池（upstream.rs）只
//! 存货接申请，串发逻辑（route/speed）只出候选 IP，机器人拿 IP 造通道，
//! 造完入池交货。
//!   · 换血：host 缺通道的 IP 各补一条 h2（黑洞触发，去留交给真实流量）；
//!   · h1.1 建连：串发序最优 IP 上连开 n 条独立 http/1.1 连接（download 门
//!     申请 h1.1 通道时由通道池 request_h1_channels 转派到这里）。
use super::{dial, dial_candidates, dial_cooling};
use crate::server::upstream as chan;
use crate::util::LogFn;

/// 换血：把 host 缺通道的 IP 都建出来（一 IP 一条 h2），直接入池，去留交给真实流量。
pub(crate) fn ensure_coverage(host: &str, log: LogFn) {
    let host = host.to_string();
    tokio::spawn(async move {
        let targets = super::route::dial_targets(&host).unwrap_or_default();
        let mut built = 0usize;
        for t in targets {
            // 只补没通道且不在冷却的 IP；有通道的不动。
            if chan::conn_count_on_ip(&t.ip) > 0 || dial_cooling(&t.ip, &t.sni) {
                continue;
            }
            let host2 = host.clone();
            let log2 = log.clone();
            let dial_job = async move {
                // 拨号/握手失败各落一行日志。
                let conn = match dial::dial_one(&t.ip, &t.sni, &t.verify, true).await {
                    Ok(c) => c,
                    Err(e) => {
                        (log2)(&format!("[池] {host2} {} 拨号失败({e}), 本轮跳过", t.ip));
                        return;
                    }
                };
                let up = match chan::h2_from_dialed(&host2, conn, &t.ip, &log2).await {
                    Ok(u) => u,
                    Err(e) => {
                        (log2)(&format!("[池] {host2} {} h2 握手失败({e}), 本轮跳过", t.ip));
                        return;
                    }
                };
                let _ = chan::store_h2(&t.ip, up);
                (log2)(&format!("[池] {host2} 新通道 {} 入池", t.ip));
            };
            tokio::spawn(dial_job);
            built += 1;
        }
        // 派发数非建成数，仅报派了几条腿。
        (log)(&format!("[池] {host} 换血: 派发 {built} 腿"));
    });
}

/// h1.1 建连：串发序最优 IP 上并发拨 n 条独立 http/1.1 连接，建成入池。
/// 同一 IP 多条 = 质量统一下的多个独立 TCP 拥塞窗口；无候选 IP 快速返回。
pub async fn build_h1_legs(host: &str, n: usize, log: &LogFn) {
    let Some(t) = dial_candidates(host).into_iter().next() else {
        (log)(&format!("[池] {host} h1.1 建连: 无可用候选 IP"));
        return;
    };
    let mut handles = Vec::new();
    for _ in 0..n {
        let (ip, sni, verify, host2) = (
            t.ip.clone(),
            t.sni.clone(),
            t.verify.clone(),
            host.to_string(),
        );
        handles.push(tokio::spawn(async move {
            let tls = dial::dial_h1(&ip, &sni, &verify)
                .await
                .map_err(|e| format!("[池] {host2} {ip} h1.1 拨号失败({e})"))?;
            let up = chan::h1_from_dialed(&host2, dial::Dialed::Tls(tls), &ip)
                .await
                .map_err(|e| format!("[池] {host2} {ip} {e}"))?;
            Ok::<chan::H1Upstream, String>(up)
        }));
    }
    let mut built = 0usize;
    for h in handles {
        match h.await {
            Ok(Ok(up)) => {
                let (ip, id) = (up.ip.clone(), up.id);
                chan::store_h1(&ip, up);
                (log)(&format!("[池] {host} h1.1 通道 {ip} 入池(id {id})"));
                built += 1;
            }
            Ok(Err(e)) => (log)(&e),
            Err(e) => (log)(&format!("[池] {host} h1.1 建连任务崩溃: {e}")),
        }
    }
    (log)(&format!(
        "[池] {host} h1.1 建连: {} 派 {n} 条, 建成 {built}",
        t.ip
    ));
}

#[cfg(test)]
#[path = "../tests/pool/builder.rs"]
mod tests;
