//! h1.1 下载通道优选机器人：镜像链解析、请求构造、响应校验、并发建连与爬坡优选归这里。
//! download 门向它领通道：通道拨成一律记进通道架（rack），领/还/补拨全走架，架按完整 URL 分桶不串文件。
use crate::robot::hands as dial;
use crate::robot::hands::Dialed;
use crate::server::upstream;
use crate::server::protocol::{self, BoxBody};
use crate::util::LogFn;
use http_body_util::BodyExt;
use std::time::{Duration, Instant};

pub(crate) use super::rack::Channel;
use super::mirror;
use super::rack;
use super::wire;

/// 建连收割窗：2.5s 到点收割已建成的，全建完提前收。
/// ⑥/⑦收拢前暂住这；发报员直连跟跳建腿借用。
pub(super) const BUILD_WINDOW: Duration = Duration::from_millis(2500);
/// 爬坡收尾窗：第一名出结果后再给 200ms，窗内爬完的算同档；到点没爬完的掐断——慢腿不值得等。
const RAMP_TAIL_WINDOW: Duration = Duration::from_millis(200);
/// 加单补拨收割窗：先建先用，窗内全灭交空。
const TOPUP_WINDOW: Duration = Duration::from_millis(1500);
/// 以下领/收工/除名全是薄封装：户口唯一在通道架，这里只保持门调用面不变。
/// 归还：通道跑完连接交回户口置空闲。
pub(crate) fn restock(key: &str, ch: Channel) {
    rack::restock(key, ch);
}

/// 整批入架（rally 产出原序保留，全部置待命——慢腿不淘汰，ECT 会少派活）。
pub(crate) fn stock_put(key: &str, chans: Vec<Channel>) {
    for c in chans {
        rack::register_channel(key, c);
    }
}

/// 领 n 条（爬坡升序优先）；只吃在架空闲，补拨走 topup。
pub(crate) fn take(key: &str, n: usize) -> Vec<Channel> {
    rack::take(key, n)
}

/// 救援快取一条，绝不拨号。
pub(crate) fn try_spare(key: &str) -> Option<Channel> {
    rack::try_spare(key)
}

/// 户口除名（通道失效/被弃，本体由调用方 Drop 断连）。
pub(crate) fn retire(key: &str, id: u64) {
    rack::retire_chan(key, id);
}

/// 直连 h1.1 通道腿：表内走架拨号原语，表内全灭不问系统 DNS（解析还是同一批 IP），表外才真名拨。
/// ⑦车队收拢前暂住这；发报员直连跟跳建腿借用。
pub(super) async fn direct_h1_rally(key: &str, host: &str, want: usize, window: Duration, log: &LogFn) -> Vec<Channel> {
    let mut out: Vec<Channel> = Vec::new();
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
    tx: tokio::sync::mpsc::Sender<Result<Channel, String>>,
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
        // 拨成交回调用方入架（rally/topup）。
        Ok::<Channel, String>(rack::new_channel(Some(m), bare, up, Some(t0.elapsed())))
    }
    .await;
    let _ = tx.send(r).await;
}

/// 建连+优选：并发建全套 → 零字节量爬坡 → 爬坡升序交货，全灭交空。
pub(crate) async fn rally(
    host: &str,
    chain_host: &str,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Vec<Channel> {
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
        let key = orig_url.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let r = match direct_h1_rally(&key, &host, 1, BUILD_WINDOW, &log2).await.pop() {
                Some(c) => Ok(c),
                None => Err(format!("{host} 直连腿串发全灭")),
            };
            let _ = tx2.send(r).await;
        });
        total += 1;
    }
    drop(tx);
    let deadline = Instant::now() + BUILD_WINDOW;
    let mut built = Vec::new();
    let mut failed = 0usize;
    let mut leg_errs: Vec<String> = Vec::new();
    while built.len() + failed < total {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break; // 收割窗到点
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
            Err(_) => break, // 窗耗尽收割
        }
    }
    // 建腿失败明细，不然镜像腿死没死无从知晓。
    if !leg_errs.is_empty() {
        (log)(&format!(
            "[优选] {host} 建腿失败 {failed}: {}",
            leg_errs.join("; ")
        ));
    }
    if built.is_empty() {
        return Vec::new();
    }
    // 零字节爬坡优选：按收尾窗收割，慢腿淘汰。
    let (ptx, mut prx) = tokio::sync::mpsc::channel(built.len());
    for mut ch in built {
        let Ok(probe) = clone_with_range(out, "bytes=0-0") else {
            continue; // 探针构造失败：这条腿不测了
        };
        let orig = orig_url.to_string();
        let log2 = log.clone();
        let ptx2 = ptx.clone();
        tokio::spawn(async move {
            let r = probe_owned(&mut ch, probe, &orig, &log2).await;
            let _ = ptx2.send((ch, r)).await;
        });
    }
    drop(ptx);
    let mut ranked: Vec<Channel> = Vec::new();
    let mut tail_deadline: Option<Instant> = None;
    let hard = Instant::now() + FIRST_BYTE_BUDGET; // 第一名的硬顶
    loop {
        let left = match tail_deadline {
            Some(t) => t.saturating_duration_since(Instant::now()),
            None => hard.saturating_duration_since(Instant::now()),
        };
        if left.is_zero() {
            break; // 收尾窗到点：其余掐断
        }
        match tokio::time::timeout(left, prx.recv()).await {
            Ok(Some((ch, Ok(())))) => {
                if tail_deadline.is_none() {
                    tail_deadline = Some(Instant::now() + RAMP_TAIL_WINDOW);
                }
                ranked.push(ch);
            }
            Ok(Some((ch, Err(e)))) => {
                let label = ch.label().to_string();
                drop(ch); // 掐断，连接随 Drop 断连
                (log)(&format!("[优选] {label} 零字节优选失败({e}), 淘汰"));
            }
            Ok(None) | Err(_) => break, // 全收完 / 窗到点收割
        }
    }
    ranked.sort_by_key(|c| c.ramp.unwrap_or_default());
    let table = ranked
        .iter()
        .map(|c| format!("{} {}ms", c.label(), c.ramp.unwrap_or_default().as_millis()))
        .collect::<Vec<_>>()
        .join(", ");
    (log)(&format!("[优选] {host} 爬坡排名: {table}"));
    ranked
}

/// 零字节优选：Range 0-0 量首字节爬坡，排空收尾帧保连接可复用；失败腿淘汰。
async fn probe_owned(
    ch: &mut Channel,
    probe: hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Result<(), String> {
    let t0 = Instant::now();
    let (resp, resolved) = wire::fetch_on_chan(ch, &probe, orig_url, log).await?;
    if let Some(url) = resolved {
        ch.resolved = Some(url);
    }
    if no_body_resp(&resp) {
        ch.ramp = Some(t0.elapsed());
        return Ok(());
    }
    let (parts, mut body) = resp.into_parts();
    let _ = parts; // 头已校验，探测只关心爬坡与体收尾
    // 首字节预算内量爬坡。
    let first = tokio::time::timeout(FIRST_BYTE_BUDGET, body.frame()).await;
    match first {
        Err(_) => return Err("首字节预算超时".into()),
        Ok(None) => return Err("响应体提前结束(0B)".into()),
        Ok(Some(Err(e))) => return Err(format!("体流错误: {e}")),
        Ok(Some(Ok(f))) => {
            if f.data_ref().is_none() {
                return Err("首帧非数据帧".into());
            }
        }
    }
    ch.ramp = Some(t0.elapsed());
    // 0-0 只剩收尾帧：排干净连接才可复用；排不动连接废（通道随 Drop 断连）。
    match tokio::time::timeout(PROBE_DRAIN_BUDGET, drain_body(body)).await {
        Err(_) => Err("体排空超时".into()),
        Ok(Err(e)) => Err(format!("体排空错误: {e}")),
        Ok(Ok(())) => Ok(()),
    }
}

/// 零字节体排空：读到 EOF 为止（1 字节响应，几帧而已）。
async fn drain_body(
    mut body: BoxBody,
) -> Result<(), std::io::Error> {
    while let Some(f) = http_body_util::BodyExt::frame(&mut body).await {
        f?;
    }
    Ok(())
}

const FIRST_BYTE_BUDGET: Duration = Duration::from_secs(5);
const PROBE_DRAIN_BUDGET: Duration = Duration::from_secs(3);

/// 纯头响应（204/304/Content-Length: 0）没有数据阶段。
pub(crate) fn no_body_resp(resp: &hyper::Response<BoxBody>) -> bool {
    matches!(
        resp.status(),
        http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
    ) || resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        == Some("0")
}

/// 克隆客户端请求并覆盖 Range 头（零字节探测用）。
pub(crate) fn clone_with_range(
    out: &hyper::Request<BoxBody>,
    range: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut b = hyper::Request::builder().method(out.method()).uri(out.uri());
    for (k, v) in out.headers() {
        if k != http::header::RANGE {
            b = b.header(k, v);
        }
    }
    b.header(http::header::RANGE, range)
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())
}

/// 在通道上发请求（真实请求/零字节探测共用）：镜像 3xx 跟 1 跳、直连跟 3 跳，返回 (响应, 跟跳终点)。
/// 加单补拨：镜像轮转 + 直连混编 n 条先建先用（未测爬坡的排在已测之后）。
pub(crate) async fn topup(
    key: &str,
    host: &str,
    chain_host: &str,
    n: usize,
    log: &LogFn,
) -> Vec<Channel> {
    let budget = 16usize.saturating_sub(rack::borrowed_count(key));
    let n = n.min(budget);
    if n == 0 {
        return Vec::new();
    }
    let chain = mirror::mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Channel, String>>(n);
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
pub(crate) async fn fast_leg(host: &str, chain_host: &str, log: &LogFn) -> Result<Channel, String> {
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

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_picker.rs"]
mod tests;
