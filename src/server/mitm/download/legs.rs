//! 车队：通道腿的拨号与建队——直连腿、镜像腿、首队（每来源一条、5 秒窗）、加单补拨、救援快拨。
//! 车队只管"把通道造出来交给架"；谁上场、派什么活归调度台，速度账归智能助手。
//! 旧"零字节爬坡优选淘汰"整套退役：爬坡由第一片竞速实测，慢腿不淘汰、ECT 少派活。

use super::mirror;
use super::rack;
use crate::robot::hands as dial;
use crate::robot::hands::Dialed;
use crate::server::upstream;
use crate::util::LogFn;
use std::time::{Duration, Instant};

/// 建连收割窗（跟跳建腿用）：先建先用，窗内全灭交空。
pub(super) const BUILD_WINDOW: Duration = Duration::from_millis(2500);
/// 首队窗：第一片开场给每个来源建首条通道，5 秒到点不等（竞速开场规则）。
const FIRST_LEGS_WINDOW: Duration = Duration::from_secs(5);
/// 加单补拨收割窗：先建先用，窗内全灭交空。
const TOPUP_WINDOW: Duration = Duration::from_millis(1500);

/// 直连 h1.1 通道腿：表内走架拨号原语，表内全灭不问系统 DNS（解析还是同一批 IP），表外才真名拨。
pub(super) async fn direct_h1_rally(key: &str, host: &str, want: usize, window: Duration, log: &LogFn) -> Vec<rack::Channel> {
    let mut out: Vec<rack::Channel> = Vec::new();
    out.extend(rack::borrow(key, host, want, window, log).await);
    if out.is_empty() && want > 0 {
        if crate::pool::route::dial_targets(host).is_some() {
            (log)(&format!("[直连腿] {host} 表内 IP 全灭, 直接失败(不问系统 DNS)"));
        } else {
            let t0 = Instant::now();
            match dial::dial_h1_named(
                host,
                crate::config::TCP_CONNECT_TIMEOUT_MS,
                crate::config::TLS_HANDSHAKE_TIMEOUT_MS,
            )
            .await
            {
                Ok(tls) => match upstream::h1_from_dialed(host, Dialed::Tls(tls)).await {
                    Ok(up) => {
                        (log)(&format!("[直连腿] {host} 表外, 系统 DNS 真名拨号"));
                        out.push(rack::new_channel(None, host.to_string(), up, Some(t0.elapsed())));
                    }
                    Err(e) => (log)(&format!("[直连腿] {host} 系统 DNS 腿 h1 握手失败: {e}")),
                },
                Err(e) => (log)(&format!("[直连腿] {host} 系统 DNS 拨号失败: {e}")),
            }
        }
    }
    out
}

/// 镜像 h1.1 通道腿：按锁定 IP 拨；链条目带 scheme，拨号用裸域名，name 保留全串供模板查找。
async fn mirror_h1_channel(
    m: String,
    tx: tokio::sync::mpsc::Sender<Result<rack::Channel, String>>,
) {
    let bare = m
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let r = async {
        // 镜像腿必须带 SNI（CF 多租户缺 SNI 拒 ClientHello）；无缓存解析一次锁 10 分钟。
        let t0 = Instant::now();
        let ip = match mirror::dns_cached(&bare) {
            Some(ip) => ip,
            None => mirror::dns_resolve_and_pin(&bare)
                .await
                .ok_or_else(|| format!("{m} 系统 DNS 解析全灭"))?,
        };
        let tls = dial::dial_h1_at_ip(
            &ip,
            &bare,
            crate::config::TCP_CONNECT_TIMEOUT_MS,
            crate::config::TLS_HANDSHAKE_TIMEOUT_MS,
        )
        .await
        .map_err(|e| format!("{m} 按缓存 IP {ip} 拨号失败: {e}"))?;
        let up = upstream::h1_from_dialed(&bare, Dialed::Tls(tls)).await?;
        // 拨成交回调入架（首队/补拨）。
        Ok::<rack::Channel, String>(rack::new_channel(Some(m), bare, up, Some(t0.elapsed())))
    }
    .await;
    let _ = tx.send(r).await;
}

/// 首条通道建队（第一片开场）：并发给每个来源（镜像链 + 直连）建第一条通道，
/// 5 秒窗到点不等；建成的全数交回，入架与竞速归门与调度台。
pub(super) async fn first_legs(key: &str, host: &str, chain_host: &str, log: &LogFn) -> Vec<rack::Channel> {
    let chain = mirror::mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(chain.len() + 1);
    let mut total = 0usize;
    for m in &chain {
        let m = m.clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_h1_channel(m, tx2));
        total += 1;
    }
    {
        let host = host.to_string();
        let key = key.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let r = match direct_h1_rally(&key, &host, 1, FIRST_LEGS_WINDOW, &log2)
                .await
                .pop()
            {
                Some(c) => Ok(c),
                None => Err(format!("{host} 直连腿串发全灭")),
            };
            let _ = tx2.send(r).await;
        });
        total += 1;
    }
    drop(tx);
    let deadline = Instant::now() + FIRST_LEGS_WINDOW;
    let mut built = Vec::new();
    let mut failed = 0usize;
    let mut leg_errs: Vec<String> = Vec::new();
    while built.len() + failed < total {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break; // 首队窗到点不等
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => built.push(ch),
            Ok(Some(Err(e))) => {
                failed += 1;
                if leg_errs.len() < 5 {
                    leg_errs.push(e);
                }
            }
            Ok(None) => break,
            Err(_) => break, // 窗到点收割
        }
    }
    // 建腿失败明细，不然镜像腿死没死无从知晓。
    if !leg_errs.is_empty() {
        (log)(&format!(
            "[车队] {host} 首队建腿失败 {failed}: {}",
            leg_errs.join("; ")
        ));
    }
    (log)(&format!(
        "[车队] {host} 首队建成 {}/{} 来源通道, 竞速开场",
        built.len(),
        total
    ));
    built
}

/// 加单补拨：镜像轮转 + 直连混编 n 条先建先用（未测爬坡的排在已测之后）。
pub(crate) async fn topup(
    key: &str,
    host: &str,
    chain_host: &str,
    n: usize,
    log: &LogFn,
) -> Vec<rack::Channel> {
    let budget = 16usize.saturating_sub(rack::borrowed_count(key));
    let n = n.min(budget);
    if n == 0 {
        return Vec::new();
    }
    let chain = mirror::mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<rack::Channel, String>>(n);
    // 直连份额一场竞速收满；无镜像配置时全走直连。
    let direct_n = if chain.is_empty() { n } else { n.div_ceil(2) };
    {
        let host = host.to_string();
        let key = key.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            for ch in direct_h1_rally(&key, &host, direct_n, TOPUP_WINDOW, &log2).await {
                let _ = tx2.send(Ok(ch)).await;
            }
        });
    }
    for i in 0..(n - direct_n) {
        let m = chain[i % chain.len()].clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_h1_channel(m, tx2));
    }
    drop(tx);
    let deadline = Instant::now() + TOPUP_WINDOW;
    let mut out = Vec::new();
    while out.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => {
                out.push(ch);
            }
            Ok(Some(Err(e))) => (log)(&e),
            Ok(None) | Err(_) => break,
        }
    }
    // 拨出即开工：身份先行入架置忙碌（连接随返回值交调用方），门用完 restock 收工。
    for ch in &out {
        rack::register_busy(key, ch);
    }
    out
}

/// 救援快拨：并发发车先建先用，存货空且等不起 topup 全窗时单要一条。
pub(crate) async fn fast_leg(host: &str, chain_host: &str, log: &LogFn) -> Result<rack::Channel, String> {
    let chain = mirror::mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(chain.len() + 1);
    for m in &chain {
        let m = m.clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_h1_channel(m, tx2));
    }
    {
        let host = host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            // 救援通道用完即弃、不入架；列头账用 host 占位即可。
            let r = match direct_h1_rally(&host, &host, 1, TOPUP_WINDOW, &log2).await.pop() {
                Some(c) => Ok(c),
                None => Err(format!("{host} 直连腿串发全灭")),
            };
            let _ = tx2.send(r).await;
        });
    }
    drop(tx);
    let deadline = Instant::now() + TOPUP_WINDOW;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => return Ok(ch),
            Ok(Some(Err(e))) => {
                (log)(&e);
                continue;
            }
            _ => break,
        }
    }
    Err(format!("救援通道拨号全灭({chain_host})"))
}
