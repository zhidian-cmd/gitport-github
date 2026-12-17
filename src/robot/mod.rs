//! 通道搭建机器人：竞速/串发造通道并交付进池收录，只管"造"；IP 测速（probe）也在此。

pub mod hands;
pub mod probe;
pub mod resolve;
pub mod route;
pub mod route_store;

use crate::pool::BUILD_WAIT_SECS;
use crate::pool::ledger::{self as ledger, H2Upstream};
use crate::settings;
use crate::util::{lock, LogFn};
use hands::Dialed;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// 候选全被其他 host 认领：调用方稍候重查池；真拨失败不走此码。
pub const ERR_ALL_CLAIMED: &str = "建连候选全被其他 host 认领";

/// 建通道分类：内容域竞速、会话域串发，只有两类。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HostClass {
    Race,
    Session,
}

/// 建通道只认内容域：内容域走竞速，其余会话域单通道串发。
/// 总机的拦截/下载/缓存分诊与此处无关，不查那张表。
pub(crate) fn host_class(host: &str) -> HostClass {
    if route::is_content(host) {
        HostClass::Race
    } else {
        HostClass::Session
    }
}

/* ---------- 串发制度（圈式：游标起步逐个试） ---------- */

/// 尝试顺序：纯按实测延迟升序，未测(0)垫底保持表序。
/// 游标不在这里插队——有游标走 serial_dial_skip 的第一段单独拨，候选表只在无游标时才加载。
fn dial_order(circle: &[route::NodeIp]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..circle.len()).collect();
    order.sort_by_key(|&i| {
        let l = circle[i].latency;
        (if l == 0 { u64::MAX } else { l }, i)
    });
    order
}

/// 串发请求描述：拨哪个 host、怎么拨。
pub struct DialSkip<'a> {
    pub host: &'a str,
    pub tls_handshake: bool,
    /// h1 腿（download 专用）：表内无SNI + ALPN 只报 http/1.1（3b0bef8 配方），不选 ECH。
    pub h1: bool,
}

/// 串发日志限速：每 host 每 60s 最多 12 行。
fn serial_try_allowed(host: &str) -> bool {
    static Q: LazyLock<Mutex<HashMap<String, (u32, Instant)>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut map = lock(&Q);
    if map.len() >= 256 {
        map.clear();
    }
    let now = Instant::now();
    let e = map.entry(host.to_string()).or_insert((0, now));
    if e.1.elapsed() >= Duration::from_secs(60) {
        *e = (0, now);
    }
    if e.0 >= 12 {
        return false;
    }
    e.0 += 1;
    true
}

/// 错误文案截断至 60 字符。
fn brief_err(msg: &str) -> String {
    let s = msg.trim();
    if s.chars().count() <= 60 {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(60).collect::<String>())
    }
}

/// 两段式建通道：有游标只拨游标那一个 IP（不加载候选表）；失败作废游标后，
/// 才加载候选按延迟从低到高串发。成功驻留游标，候选全试完仍败才报错。
pub async fn serial_dial_skip(
    req: DialSkip<'_>,
    log: Option<&LogFn>,
) -> Result<(Dialed, String), String> {
    use crate::pool::note_failure;
    use hands::{claim_dial, cursor_commit, cursor_for, dial_one,
        dial_one_ech, release_dial};
    let DialSkip {
        host,
        tls_handshake,
        h1,
    } = req;
    let Some(row) = route::route_for(host) else {
        return Err(format!("域名不在路由表({host})"));
    };
    let key = row.key.clone();
    // 与 cursor_note 同闸：内容域不记游标，退回串发也不写孤儿游标。
    let track = !row.content;

    // —— 第一段：会话域有游标 → 只拨游标那一个 IP，根本不解析候选表 ——
    // 游标只存 IP，不带该 IP 的 ech 配置：游标腿走普通拨号，失败作废后第二段会带完整信息重试。
    if track {
        if let Some(cursor_ip) = cursor_for(&key) {
            let claim = tls_handshake;
            if !claim || claim_dial(&cursor_ip) {
                let t0 = Instant::now();
                let result = if h1 {
                    hands::dial_ip_h1(&cursor_ip).await
                } else {
                    dial_one(&cursor_ip, tls_handshake).await
                };
                if claim {
                    release_dial(&cursor_ip);
                }
                match result {
                    Ok(conn) => {
                        return Ok((conn, cursor_ip)); // 成功：保留游标，直接交付
                    }
                    Err(e) => {
                        if let Some(log) = log {
                            if serial_try_allowed(host) {
                                log(&format!(
                                    "[串发] {host} 游标 {cursor_ip} 失败({}) {}ms, 作废转候选串发",
                                    brief_err(&e.to_string()),
                                    t0.elapsed().as_millis()
                                ));
                            }
                        }
                        // 游标失败无通道对象：只清游标 + 延迟沉底（摘通道自动跳过），随后转第二段重选。
                        note_failure(host, &cursor_ip, None).await;
                    }
                }
            }
        }
    }

    // —— 第二段：无游标(含刚作废) → 加载候选表，按延迟从低到高串发 ——
    let circle = route::dial_targets(host).unwrap_or_default();
    if circle.is_empty() {
        return Err(format!("路由 [{key}] 没有可用候选 IP({host})"));
    }
    let order = dial_order(&circle);

    let mut last_err: Option<String> = None;
    let mut tried = 0usize;
    for &ci in order.iter() {
        let p = &circle[ci];
        // 认领只服务 h2 池去重；TCP 隧道腿不进池也不读认领表。
        let claim = tls_handshake;
        if claim && !claim_dial(&p.ip) {
            continue;
        }
        tried += 1;
        let t0 = Instant::now();
        // ech 行走双信封拨号（真名锁内层）；仅 TLS 腿触发。h1 腿走无SNI 配方，不选 ECH。
        let result = if h1 {
            hands::dial_ip_h1(&p.ip).await
        } else {
            match (tls_handshake, &p.ech) {
                (true, Some(ech_name)) => dial_one_ech(&p.ip, host, ech_name).await,
                _ => dial_one(&p.ip, tls_handshake).await,
            }
        };
        if claim {
            release_dial(&p.ip);
        }
        let dt = t0.elapsed();
        // 失败才留行（限速）；成功腿必有 [上游] 行。
        if let (Some(log), Err(e)) = (log, &result) {
            if serial_try_allowed(host) {
                log(&format!(
                    "[串发] {host} 试 {} 失败({}) {}ms [{tried}/{}]",
                    p.ip,
                    brief_err(&e.to_string()),
                    dt.as_millis(),
                    order.len()
                ));
            }
        }
        match result {
            Ok(conn) => {
                // 成功驻留，快照落盘 settings.last_ip。
                if track {
                    let snap = cursor_commit(&key, &p.ip);
                    settings::set_last_ips(snap);
                }
                return Ok((conn, p.ip.clone()));
            }
            Err(e) => {
                last_err = Some(e.to_string());
                continue;
            }
        }
    }

    if tried == 0 {
        // 一条腿都没轮到拨 = 候选全被认领：哨兵让调用方稍候重查池。
        return Err(ERR_ALL_CLAIMED.to_string());
    }
    // 绕表全灭：如实报错，不设冷却窗口。
    if let Some(log) = log {
        log(&format!(
            "[串发] {host} [{key}] 全灭({tried} 试, 累计 {:?})",
            last_err.as_deref().unwrap_or("未知")
        ));
    }
    Err(format!(
        "直连串发全灭: {}",
        last_err.as_deref().unwrap_or("未知")
    ))
}

/// 内容域 TCP 竞速（仅 MITM 关隧道用）：并发拨 TCP，首个通的开管；不认领、不错峰、不建池；会话域不进。
pub async fn tcp_race_connect(host: &str) -> Result<(Dialed, String), String> {
    use hands::dial_one;
    let cands = route::dial_targets(host).unwrap_or_default();
    if cands.is_empty() {
        return Err(format!("{host} 没有可用候选 IP, 走兜底"));
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<(Dialed, String), String>>(cands.len());
    for node in cands {
        let tx2 = tx.clone();
        tokio::spawn(async move {
            match dial_one(&node.ip, false).await {
                Ok(conn) => {
                    let _ = tx2.send(Ok((conn, node.ip.clone()))).await;
                }
                Err(e) => {
                    let _ = tx2.send(Err(format!("{} 拨号失败({e})", node.ip))).await;
                }
            }
        });
    }
    drop(tx);
    // 首个通的即胜，其余随 rx drop 自灭。
    let mut last: Option<String> = None;
    loop {
        match rx.recv().await {
            Some(Ok((conn, ip))) => return Ok((conn, ip)),
            Some(Err(e)) => last = Some(e),
            None => {
                return Err(last.unwrap_or_else(|| format!("{host} TCP 竞速全败")));
            }
        }
    }
}

/* ---------- h2 通道诞生 ---------- */

/// 通道诞生：h2 握手 + 交给池子看护任务；返回句柄（尚未入库）。
pub async fn h2_from_dialed(
    host: &str,
    conn_io: Dialed,
    ip: &str,
    log: &LogFn,
) -> Result<H2Upstream, String> {
    use ledger::NEXT_ID;
    // h2 窗口顶到 2^31−1（默认 64KB 太窄）：仅是在途额度不预分配内存，连接级须一次给足。
    let h2_window = i32::MAX as u32; // h2 MAX_WINDOW_SIZE，builder assert 通过
    let mut cb = h2::client::Builder::new();
    cb.initial_window_size(h2_window)
        .initial_connection_window_size(h2_window);
    // h2 握手限时，防对端装死持有 per-host 拨号锁。
    let (send, conn) = tokio::time::timeout(
        std::time::Duration::from_secs(crate::config::H2_HANDSHAKE_TIMEOUT_SECS),
        cb.handshake(conn_io),
    )
    .await
    .map_err(|_| {
        format!(
            "h2 握手超时({}s): {host}",
            crate::config::H2_HANDSHAKE_TIMEOUT_SECS
        )
    })?
    .map_err(|e| format!("h2 握手失败: {e}"))?;
    let session = host_class(host) == HostClass::Session;
    // 使用说明：表内域名取该 IP 节点声明的全部 host，表外只有本次拨号的 host。
    let hosts = if route::route_for(host).is_some() {
        route::hosts_of_ip(ip).unwrap_or_else(|| vec![host.to_string()])
    } else {
        vec![host.to_string()]
    };
    // id 建连时定下，驱动据此精确自摘。
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let close = Arc::new(tokio::sync::Notify::new());
    // 连接交给自己的任务管：帧收发、闲置焚毁、断开自摘。
    ledger::spawn_conn_driver(ledger::ConnDriver {
        ip: ip.to_string(),
        id,
        conn,
        session,
        close: close.clone(),
        log: log.clone(),
    });
    Ok(H2Upstream {
        ip: ip.to_string(),
        id,
        hosts,
        inflight: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        close,
        send,
    })
}

/* ---------- h2 建连：单腿串发与多路竞速 ---------- */

/// 单通道拨号：串发选 IP → boring 握手（SNI 骗墙）→ h2。
/// detach=true：拨好后不入公共池，交给调用方（download 副本池）自管生命周期。
pub(crate) async fn h2_dial(host: &str, log: &LogFn, detach: bool) -> Result<H2Upstream, String> {
    let t_dial = std::time::Instant::now();
    let (conn_io, ip) = serial_dial_skip(
        DialSkip {
            host,
            tls_handshake: true,
            h1: false,
        },
        Some(log),
    )
    .await
    .map_err(|e| e.to_string())?;
    let dial_ms = t_dial.elapsed().as_millis();
    let up = h2_from_dialed(host, conn_io, &ip, log).await?;
    // 默认先入库再交付；detach 通道交给 download 副本池，不进公共池（不受 20s 闲置焚毁）。
    let up = if detach { up } else { ledger::store_h2(up) };
    // ECH 腿按候选实况打标，不冒充无SNI。
    let via_ech = route::dial_targets(host)
        .and_then(|ts| ts.iter().find(|p| p.ip == ip).and_then(|p| p.ech.clone()))
        .is_some();
    (log)(&format!(
        "[上游] {host} <- {ip} {}拨{dial_ms}ms",
        if via_ech { "(ECH 双信封) " } else { "" }
    ));
    Ok(up)
}

/// 竞速腿带实测 dial_ms，胜者当场交付并收录池子。
pub(crate) struct RaceLeg {
    pub ip: String,
    pub dial_ms: u64,
    up: H2Upstream,
}

/// 竞速硬窗 8s。
const RACE_WINDOW_SECS: u64 = 8;

/// 内容域竞速：全部候选 IP 一 IP 一腿原地并发，首胜即收，其余当场斩杀。
async fn race_build(host: &str, log: &LogFn, detach: bool) -> Result<H2Upstream, String> {
    let cands = route::dial_targets(host).unwrap_or_default();
    if cands.len() < 2 {
        // 候选不足两条：退回单腿串发。
        return h2_dial(host, log, detach).await;
    }
    // 认领上移父级：认上的 IP 才出生，任务内不碰认领，中止任务不漏释放。
    let mut started: Vec<String> = Vec::new();
    let mut pending: Vec<tokio::task::JoinHandle<Result<RaceLeg, String>>> = Vec::new();
    for node in cands {
        if !hands::claim_dial(&node.ip) {
            continue;
        }
        started.push(node.ip.clone());
        let host2 = host.to_string();
        let log2 = log.clone();
        pending.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let conn = hands::dial_one(&node.ip, true)
                .await
                .map_err(|e| format!("{} 拨号失败({e})", node.ip))?;
            let dial_ms = t0.elapsed().as_millis() as u64;
            let up = h2_from_dialed(&host2, conn, &node.ip, &log2)
                .await
                .map_err(|e| format!("{} h2 失败({e})", node.ip))?;
            Ok(RaceLeg {
                ip: node.ip.clone(),
                dial_ms,
                up,
            })
        }));
    }
    // 首胜即收；全灭或窗到点收摊。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(RACE_WINDOW_SECS);
    let mut winner: Option<RaceLeg> = None;
    let mut last: Option<String> = None;
    let mut attempted = 0usize;
    loop {
        if winner.is_some() || pending.is_empty() {
            break;
        }
        let fut = futures_util::future::select_all(std::mem::take(&mut pending));
        match tokio::time::timeout_at(deadline, fut).await {
            Ok((res, _, rest)) => {
                pending = rest;
                match res {
                    Ok(Ok(leg)) => winner = Some(leg),
                    Ok(Err(e)) => {
                        attempted += 1;
                        last = Some(e);
                    }
                    Err(_) => {} // 腿任务 panic：同败者，不计入 attempted
                }
            }
            Err(_) => {
                // 窗到点：腿脱离托管，在途拨号照常走完，成品不入池由驱动闲置焚毁。
                break;
            }
        }
    }
    // 斩杀在途腿：输家死在握手半途，通道压根不生成；认领父级统一释放。
    for h in &pending {
        h.abort();
    }
    // 迟到腿收尸：斩令前已完成未认领的成品腿当场关闭，绝不入池。
    for h in pending {
        if h.is_finished() {
            if let Ok(Ok(leg)) = h.await {
                leg.up.close.notify_one();
            }
        }
    }
    for ip in &started {
        hands::release_dial(ip);
    }
    match winner {
        Some(leg) => {
            (log)(&format!(
                "[建连] {host} 竞速首胜 {} 拨{}ms({} 路试)",
                leg.ip,
                leg.dial_ms,
                started.len()
            ));
            Ok(if detach { leg.up } else { ledger::store_h2(leg.up) })
        }
        None => {
            if attempted == 0 {
                // 一条都没轮到拨 = 候选全被认领：哨兵让调用方稍候重查池。
                return Err(ERR_ALL_CLAIMED.to_string());
            }
            // 全败如实报错，交上层兜底（与串发一致，不骑现成）。
            Err(last.unwrap_or_else(|| format!("{host} 竞速全败")))
        }
    }
}

/// 串发建连（会话域/低频域恒单腿）：全局认领保证同 IP 同时只一条腿；只建新的不查池。
async fn dial_h2_race(host: &str, log: &LogFn, detach: bool) -> Result<H2Upstream, String> {
    let host = host.to_string();
    let log2 = log.clone();
    let handle = tokio::spawn(async move { h2_dial(&host, &log2, detach).await });
    // 串发独立跑，超窗只影响本请求。
    match tokio::time::timeout(Duration::from_secs(BUILD_WAIT_SECS), handle).await {
        Err(_) => Err(format!("串发建连硬窗({}s)耗尽, 走兜底", BUILD_WAIT_SECS)),
        Ok(Err(e)) => Err(format!("串发任务异常: {e}")),
        Ok(Ok(result)) => result,
    }
    // 晚成腿已自入库，不等不补。
}

/// 建连统一入口：表内候选试完全败才报错，调用方走兜底。
pub async fn dial_upstream(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    dial_upstream_ex(host, log, false).await
}

/// download 专用：表内拨号但不入公共池，通道交副本池自管。
pub async fn dial_upstream_detached(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    dial_upstream_ex(host, log, true).await
}

async fn dial_upstream_ex(host: &str, log: &LogFn, detach: bool) -> Result<H2Upstream, String> {
    let targets =
        route::dial_targets(host).ok_or_else(|| format!("域名不在路由表({host})"))?;
    if targets.is_empty() {
        return Err(format!("{host} 表内没有可用候选 IP, 走 fallback"));
    }
    if host_class(host) == HostClass::Race {
        return race_build(host, log, detach).await;
    }
    dial_h2_race(host, log, detach).await
}

/// 表外镜像站建通道：真 SNI + 证书不校验 + 固定 h2，先拨 memo 候选，全灭 DoH 现取重拨一轮。
/// 返回 (入池通道, 实际参拨候选, 拨败 IP)，记忆簿记归池子。
pub(crate) async fn dial_by_name(
    host: &str,
    ips: &[String],
    log: &LogFn,
) -> Result<(H2Upstream, Vec<String>, Vec<String>), String> {
    dial_by_name_ex(host, ips, log, false).await
}

/// download 专用：表外镜像拨号但不入公共池，通道交副本池自管。
pub async fn dial_by_name_detached(
    host: &str,
    ips: &[String],
    log: &LogFn,
) -> Result<(H2Upstream, Vec<String>, Vec<String>), String> {
    dial_by_name_ex(host, ips, log, true).await
}

async fn dial_by_name_ex(
    host: &str,
    ips: &[String],
    log: &LogFn,
    detach: bool,
) -> Result<(H2Upstream, Vec<String>, Vec<String>), String> {
    if !ips.is_empty() {
        match dial_name_race(host, ips, log, detach).await {
            Ok((up, failed)) => return Ok((up, ips.to_vec(), failed)),
            Err((failed, e)) => {
                (log)(&format!("[建连] {host} 候选 {failed:?} 全灭: {e}"));
            }
        }
    }
    // 全灭 → 点名要 IP（系统 DNS + 三家 DoH 四路并发现取），封顶 8 个重拨一轮。
    let fresh: Vec<String> = resolve::ips(host)
        .await
        .into_iter()
        .map(|a| a.ip().to_string())
        .take(8)
        .collect();
    if fresh.is_empty() {
        return Err(format!("{host} 系统 DNS 与 DoH 均未给出可用地址"));
    }
    (log)(&format!("[建连] {host} DoH 现取 {} 个候选", fresh.len()));
    match dial_name_race(host, &fresh, log, detach).await {
        Ok((up, failed)) => Ok((up, fresh, failed)),
        Err((failed, e)) => {
            (log)(&format!("[建连] {host} 候选 {failed:?} 全灭: {e}"));
            Err(e)
        }
    }
}

/// 会话域式串发拨一组候选（真 SNI）：按表序从第一个开始，通了就停、不通才下一个；
/// 不并发、不竞速。首个建成的即交付，之前拨败的 IP 收集返回供 memo 簿记。
async fn dial_name_race(
    host: &str,
    ips: &[String],
    log: &LogFn,
    detach: bool,
) -> Result<(H2Upstream, Vec<String>), (Vec<String>, String)> {
    let mut failed: Vec<String> = Vec::new();
    let mut last_err = String::new();
    for ip in ips {
        let tls = match hands::dial_one_sni(ip, host).await {
            Ok(t) => t,
            Err(e) => {
                last_err = format!("{ip} 拨号失败({e})");
                (log)(&format!("[建连] {host} 候选 {ip} 拨号失败: {e}"));
                failed.push(ip.clone());
                continue;
            }
        };
        if let Err(e) = hands::require_alpn_h2(&tls, ip) {
            last_err = e.clone();
            (log)(&format!("[建连] {host} 候选 {ip} {e}"));
            failed.push(ip.clone());
            continue;
        }
        let up = match h2_from_dialed(host, hands::Dialed::Tls(tls), ip, log).await {
            Ok(u) => u,
            Err(e) => {
                last_err = format!("{ip} h2 失败({e})");
                (log)(&format!("[建连] {host} 候选 {ip} h2 失败: {e}"));
                failed.push(ip.clone());
                continue;
            }
        };
        let up = if detach {
            (log)(&format!("[建连] {host} by-name 首胜 {ip}, 交副本池"));
            up
        } else {
            (log)(&format!("[建连] {host} by-name 首胜 {ip}, 入池"));
            ledger::store_h2(up)
        };
        return Ok((up, failed));
    }
    Err((failed, last_err))
}

#[cfg(test)]
#[path = "../tests/robot/mod.rs"]
mod tests;
