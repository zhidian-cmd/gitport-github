//! 建连机器人：拨号搭建是这里唯一的活。角色分工：通道池（upstream.rs）只
//! 存货接申请，串发逻辑（route）只出候选 IP，机器人拿 IP 造通道，造完入池交货。
//!   · h1.1 建连：串发序最优 IP 上连开 n 条独立 http/1.1 连接（download 门
//!     申请 h1.1 通道时由通道池 request_h1_channels 转派到这里）。
use super::{dial, dial_candidates};
use crate::server::upstream as chan;
use crate::util::LogFn;

/// h1.1 建连：串发序最优 IP 上并发拨 n 条独立 http/1.1 连接，建成入池。
/// 同一 IP 多条 = 质量统一下的多个独立 TCP 拥塞窗口；无候选 IP 快速返回。
pub async fn build_h1_legs(host: &str, n: usize, log: &LogFn) {
    let Some(t) = dial_candidates(host).into_iter().next() else {
        (log)(&format!("[池] {host} h1.1 建连: 无可用候选 IP"));
        return;
    };
    let mut handles = Vec::new();
    for _ in 0..n {
        let (ip, verify, host2) = (t.ip.clone(), t.verify.clone(), host.to_string());
        handles.push(tokio::spawn(async move {
            let tls = dial::dial_h1(&ip, &verify)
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
