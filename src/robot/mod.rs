//! 通道搭建机器人：竞速取最速、串发游标驻留；握手执行器与钥匙铺随行。
//! 只管"造"，交付进池子收录；不查池、不分配。IP 测速（probe）也在此：借手拨号量延迟，回写登记处。

pub mod hands;
pub mod keys;
pub mod probe;
pub mod resolve;

use crate::config::{TCP_CONNECT_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS};
use crate::pool::{route, BUILD_WAIT_SECS};
use crate::pool::ledger::{self as ledger, H2Upstream};
use crate::settings;
use crate::util::{lock, LogFn};
use hands::Dialed;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// 熔断：按 host 记账，过期惰性清除，硬顶防沉淀。
pub struct Breaker {
    ttl_secs: u64,
    map: std::sync::OnceLock<Mutex<HashMap<String, Instant>>>,
}
impl Breaker {
    pub const fn new(ttl_secs: u64) -> Self {
        Self {
            ttl_secs,
            map: std::sync::OnceLock::new(),
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Instant>> {
        self.map
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }
    pub fn open(&self, host: &str) -> bool {
        let mut m = self.lock();
        match m.get(host) {
            Some(until) if Instant::now() < *until => true,
            Some(_) => {
                m.remove(host);
                false
            }
            None => false,
        }
    }
    pub fn set(&self, host: &str) {
        let mut m = self.lock();
        const HARD_CAP: usize = 4096;
        if m.len() >= HARD_CAP {
            let now = Instant::now();
            m.retain(|_, until| now < *until);
            if m.len() >= HARD_CAP {
                m.clear();
            }
        }
        m.insert(
            host.to_string(),
            Instant::now() + Duration::from_secs(self.ttl_secs),
        );
    }
    /// 测试专用清账。
    #[cfg(test)]
    pub fn clear(&self, host: &str) {
        self.lock().remove(host);
    }
}

/// 串发全灭冷却 30s：全灭后直接走兜底。
pub static SERIAL_COOL: Breaker = Breaker::new(30);

/// 候选全被其他 host 认领：调用方稍候重查池；真拨失败不走此码。
pub const ERR_ALL_CLAIMED: &str = "建连候选全被其他 host 认领";

/// 拨号耗时超过此值 = GFW 抖动：记实测延迟，游标挪窝别黏慢 IP。
const DIAL_SLOW_MS: u64 = 1500;

/// 编译期断言：TCP+TLS 拨号合计 > DIAL_SLOW_MS，否则慢成功检测失效。
const _: () = assert!(
    TCP_CONNECT_TIMEOUT_MS + TLS_HANDSHAKE_TIMEOUT_MS > DIAL_SLOW_MS,
    "TCP+TLS 拨号合计必须 > DIAL_SLOW_MS(1500), 否则慢成功检测窗失效"
);

/// host 三类：内容域/下载域竞速取最速；其余单通道串发。
/// 下载域清单（硬编码，与资产域/缓存判定同风格）。
const DOWNLOAD_HOSTS: [&str; 6] = [
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "media.githubusercontent.com",
];

fn is_download_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    DOWNLOAD_HOSTS.contains(&h.as_str())
}

/// 下载域拨号行为对齐内容域。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HostClass {
    Content,
    Session,
    Download,
}

/// 类别判定：content 走路由表；下载域走硬编码清单；其余归 session 单通道串发。

pub(crate) fn host_class(host: &str) -> HostClass {
    if route::is_content(host) {
        HostClass::Content
    } else if is_download_host(host) {
        HostClass::Download
    } else {
        HostClass::Session
    }
}

/// 单通道原因文案。
fn single_channel_reason(class: HostClass) -> String {
    match class {
        HostClass::Session => "单通道串发: 不开第二条".to_string(),
        HostClass::Content => "内容域候选不足: 单通道".to_string(),
        HostClass::Download => "下载域候选不足: 单通道".to_string(),
    }
}

/* ---------- 串发制度（圈式：游标起步逐个试） ---------- */

/// 尝试顺序：游标 IP 优先，其余按延迟升序、未测垫底保持表序；内容域竞速不看。
fn dial_order(circle: &[route::NodeIp], start_ip: Option<&str>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..circle.len()).collect();
    order.sort_by_key(|&i| {
        let l = circle[i].latency;
        (if l == 0 { u64::MAX } else { l }, i)
    });
    // 游标置顶。
    if let Some(ip) = start_ip {
        if let Some(pos) = circle.iter().position(|p| p.ip == ip) {
            if let Some(at) = order.iter().position(|&j| j == pos) {
                order.remove(at);
                order.insert(0, pos);
            }
        }
    }
    order
}

/// 串发请求描述：拨哪个 host、怎么拨。
pub struct DialSkip<'a> {
    pub host: &'a str,
    pub tls_handshake: bool,
    pub skip_ips: &'a [String],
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

/// 圈式串发：游标起步逐个试，成功驻留/失败前移/全灭冷却 30s；skip_ips 硬排除已占用 IP。
pub async fn serial_dial_skip(
    req: DialSkip<'_>,
    log: Option<&LogFn>,
) -> Result<(Dialed, String), String> {
    use hands::{claim_dial, cursor_advance, cursor_commit, cursor_for, dial_cooling, dial_one,
        dial_one_ech, note_dead, release_dial};
    let DialSkip {
        host,
        tls_handshake,
        skip_ips,
    } = req;
    if SERIAL_COOL.open(host) {
        return Err("串发冷却中(全灭后 30s 内), 快速失败".to_string());
    }
    let Some(row) = route::route_for(host) else {
        return Err(format!("域名不在路由表({host})"));
    };
    let key = row.key.clone();
    // 与 cursor_note 同闸：内容域不记游标，退回串发也不写孤儿游标。
    let track = !row.content;
    let mut circle = route::dial_targets(host).unwrap_or_default();
    let total_candidates = circle.len();
    if !skip_ips.is_empty() {
        let filtered: Vec<route::NodeIp> = circle
            .iter()
            .filter(|p| !skip_ips.iter().any(|s| s == &p.ip))
            .cloned()
            .collect();
        if !filtered.is_empty() {
            circle = filtered;
        }
    }
    // 已有通道被 skip 的数量（滤空时保留原表，不计）。
    let occupied_n = total_candidates - circle.len();
    if circle.is_empty() {
        return Err(format!("路由 [{key}] 没有可用候选 IP({host})"));
    }
    let start_ip = cursor_for(&key);
    let order = dial_order(&circle, start_ip.as_deref());

    let mut last_err: Option<String> = None;
    let mut tried = 0usize;
    let mut dead_skipped = 0usize;
    let mut claimed_skipped = 0usize;
    for (oi, &ci) in order.iter().enumerate() {
        let p = &circle[ci];
        // 死亡退避：TCP/h2 失败与 TLS 握手超时都记 IP 粒度。
        if dial_cooling(&p.ip) {
            dead_skipped += 1;
            continue;
        }
        // TLS 拨号走全局认领（同 IP 至多一条腿）；TCP 隧道腿不认领。
        if tls_handshake && !claim_dial(&p.ip) {
            claimed_skipped += 1;
            continue;
        }
        tried += 1;
        let t0 = Instant::now();
        // ech 行走双信封拨号（真名锁内层）；TLS 腿才可能触发——纯 TCP 隧道腿照旧。
        let result = match (&p.ech, tls_handshake) {
            (Some(ech_name), true) => dial_one_ech(&p.ip, host, ech_name).await,
            _ => dial_one(&p.ip, tls_handshake).await,
        };
        if tls_handshake {
            release_dial(&p.ip);
        }
        let dt = t0.elapsed();
        // 每次尝试留一行日志（限速）。
        if let Some(log) = log {
            if serial_try_allowed(host) {
                let verdict = match &result {
                    Ok(_) => "成功".to_string(),
                    Err(e) => format!("失败({})", brief_err(&e.to_string())),
                };
                log(&format!(
                    "[串发] {host} 试 {} {verdict} {}ms [{tried}/{}]",
                    p.ip,
                    dt.as_millis(),
                    order.len()
                ));
            }
        }
        match result {
            Ok(conn) => {
                // 成功驻留；落盘 settings.last_ip（无变化则 no-op）。
                if track {
                    let snap = cursor_commit(&key, &p.ip);
                    settings::set_last_ips(snap);
                }
                return Ok((conn, p.ip.clone()));
            }
            Err(e) => {
                last_err = Some(e.to_string());
                // 前移到下一候选；物理顺序不动、零写盘（内容域不记）。
                if track {
                    let n = order.len();
                    let next = &circle[order[(oi + 1) % n]];
                    cursor_advance(&key, &next.ip);
                }
                // TCP 失败进死亡退避；TLS 失败只前移。
                let msg = e.to_string();
                let tcp_level = msg_is_tcp_dead(&e);
                if tcp_level {
                    note_dead(&p.ip);
                }
                // TLS 握手超时 = 节点级死亡退避。
                let timed_out = e.kind() == std::io::ErrorKind::TimedOut
                    || msg.contains("超时")
                    || msg.to_lowercase().contains("timed out");
                if tls_handshake && !tcp_level && timed_out {
                    note_dead(&p.ip);
                }
                continue;
            }
        }
    }

    if tried == 0 {
        // 一条腿都没轮到拨 = 候选全被认领：哨兵让调用方稍候重查池。
        if claimed_skipped > 0 {
            return Err(ERR_ALL_CLAIMED.to_string());
        }
        return Err(format!(
            "[{key}] {host} 无可拨候选: 共 {total_candidates} 个, {occupied_n} 个已有通道被跳过, \
             {dead_skipped} 个死亡冷却"
        ));
    }
    // 绕表全灭：冷却 30s 快速失败（镜像只归下载门，普通流量无镜像兜底）。
    SERIAL_COOL.set(host);
    if let Some(log) = log {
        log(&format!(
            "[串发] {host} [{key}] 全灭({tried} 试 / {dead_skipped} 冷却中, 累计 {:?}), 冷却 30s 快速失败",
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
    use hands::{dial_candidates, dial_one, note_dead};
    if SERIAL_COOL.open(host) {
        return Err("串发冷却中(全灭后 30s 内), 走兜底".to_string());
    }
    let cands = dial_candidates(host);
    if cands.is_empty() {
        return Err(format!("{host} 候选 IP 全部在边冷却中, 走兜底"));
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
                    // TCP 失败进死亡退避（同串发判据）。
                    if msg_is_tcp_dead(&e) {
                        note_dead(&node.ip);
                    }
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
                // 全灭冷却 30s（MITM 关模式无镜像豁免，直落系统 DNS）。
                SERIAL_COOL.set(host);
                return Err(last.unwrap_or_else(|| format!("{host} TCP 竞速全败")));
            }
        }
    }
}

/// TCP 层失败判据（同串发）：IP 对谁都死才进死亡退避。
pub(crate) fn msg_is_tcp_dead(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionRefused
        || e.kind() == std::io::ErrorKind::ConnectionReset
        || e.kind() == std::io::ErrorKind::ConnectionAborted
        || e.to_string().starts_with("TCP")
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
    // h2 窗口顶到 2^31−1（默认 64KB 太窄）：仅是在途额度、不预分配内存，背压靠 release_capacity，连接级须一次给足。
    let h2_window = i32::MAX as u32; // 2147483647 = h2 MAX_WINDOW_SIZE，三个 builder 的 assert 均通过
    let mut cb = h2::client::Builder::new();
    cb.initial_window_size(h2_window) // 流级顶格
        .initial_connection_window_size(h2_window); // 连接级顶格（所有流共享）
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
    // 流上限用 SETTINGS 下发值，钳到 100（防 h2 回 u32::MAX 使评分失真）。
    let max_streams = conn.max_concurrent_send_streams().max(1).min(100) as u32;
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
        owner: Some(host.to_string()),
        max_streams,
        inflight: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        overflow: false,
        close,
        send,
    })
}

/* ---------- h2 建连：单腿串发与多路竞速 ---------- */

/// 单通道拨号：串发选 IP → boring 握手（SNI 骗墙，证书按锚点校验）→ h2。
pub(crate) async fn h2_dial(
    host: &str,
    log: &LogFn,
    skip_ips: &[String],
) -> Result<H2Upstream, String> {
    use hands::{cursor_note, note_dead};
    let t_dial = std::time::Instant::now();
    let (conn_io, ip) = serial_dial_skip(
        DialSkip {
            host,
            tls_handshake: true,
            skip_ips,
        },
        Some(log),
    )
    .await
    .map_err(|e| e.to_string())?;
    let dial_ms = t_dial.elapsed().as_millis();
    // 拨号慢的 IP 游标挪窝（排序基线由设置页 IP 测速刷新）。
    if dial_ms as u64 >= DIAL_SLOW_MS {
        cursor_note(host, &ip, false);
    }
    let t_h2 = std::time::Instant::now();
    // h2 谈不成 = IP 建不成通道，进全局死亡退避。
    let up = h2_from_dialed(host, conn_io, &ip, log)
        .await
        .map_err(|e| {
            note_dead(&ip);
            e
        })?;
    let h2_ms = t_h2.elapsed().as_millis();
    // 先入库再交付：调用方拿到池里那条；别人已建好则丢弃自己拨的。
    let up = ledger::store_h2(&ip, up);
    // 分段计时落一行（拨号 vs h2 握手）。
    (log)(&format!(
        "[上游] {host} <- {ip} (无SNI直连, h2, 拨{dial_ms}ms+握手{h2_ms}ms)"
    ));
    Ok(up)
}

/// 竞速腿带实测 dial_ms，胜者当场交付并收录池子。
#[derive(Clone)]
pub(crate) struct RaceLeg {
    pub ip: String,
    pub dial_ms: u64,
    up: H2Upstream,
}

/// 竞速硬窗 8s。
const RACE_WINDOW_SECS: u64 = 8;

/// 内容域竞速：全部候选 IP 一 IP 一腿原地并发，首胜即收，其余当场斩杀。
async fn race_build(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    let cands = hands::dial_candidates(host);
    if cands.len() < 2 {
        // 候选不足两条：退回单腿串发。
        return h2_dial(host, log, &[]).await;
    }
    (log)(&format!(
        "[建连] {host} {} 路竞速(原地并发, 首胜即收)",
        cands.len()
    ));
    // 认领上移父级：认上的 IP 才出生，任务内不碰认领，中止任务不漏释放。
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<RaceLeg, String>>(cands.len());
    let mut started: Vec<String> = Vec::new();
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    for node in cands {
        if !hands::claim_dial(&node.ip) {
            continue; // 同 IP 别的腿在拨，本腿不出场。
        }
        started.push(node.ip.clone());
        let host2 = host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let conn = match hands::dial_one(&node.ip, true).await {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx2.send(Err(format!("{} 拨号失败({e})", node.ip))).await;
                    return;
                }
            };
            let dial_ms = t0.elapsed().as_millis() as u64;
            let up = match h2_from_dialed(&host2, conn, &node.ip, &log2).await {
                Ok(u) => u,
                Err(e) => {
                    hands::note_dead(&node.ip);
                    let _ = tx2.send(Err(format!("{} h2 失败({e})", node.ip))).await;
                    return;
                }
            };
            let _ = tx2
                .send(Ok(RaceLeg {
                    ip: node.ip.clone(),
                    dial_ms,
                    up,
                }))
                .await;
        }));
    }
    drop(tx);
    // 首胜即收：首个成功腿当场交付，不等排名陪跑。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(RACE_WINDOW_SECS);
    let mut winner: Option<RaceLeg> = None;
    let mut last: Option<String> = None;
    let mut attempted = 0usize;
    while winner.is_none() {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(Ok(leg))) => winner = Some(leg),
            Ok(Some(Err(e))) => {
                attempted += 1;
                last = Some(e);
            }
            Ok(None) => break, // 全部腿报完（全灭或无人参赛）
            Err(_) => break,   // 窗到点
        }
    }
    // 斩杀在途任务：输家死在握手半途，通道压根不生成；认领父级统一释放。
    for h in &handles {
        h.abort();
    }
    // 迟到腿后台收尸：斩令前一刻送达的成品腿当场关闭，绝不入池。
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            if let Ok(leg) = r {
                leg.up.close.notify_one();
            }
        }
    });
    for ip in &started {
        hands::release_dial(ip);
    }
    match winner {
        Some(leg) => {
            (log)(&format!(
                "[建连] {host} 竞速首胜: {}(拨{}ms)",
                leg.ip, leg.dial_ms
            ));
            Ok(ledger::store_h2(&leg.ip, leg.up))
        }
        None => {
            if attempted == 0 {
                // 一条都没轮到拨 = 候选全被认领：哨兵让调用方稍候重查池。
                return Err(ERR_ALL_CLAIMED.to_string());
            }
            // 全灭兜底：池内现成通道骑走（他人刚建好的）。
            for ip in &started {
                if let Some(up) = ledger::pooled_normal(ip) {
                    (log)(&format!("[建连] {host} 竞速全败, 骑池内现成 {ip}"));
                    return Ok(up);
                }
            }
            // 真失败：照旧报错，冷却表已记账。
            Err(last.unwrap_or_else(|| format!("{host} 竞速全败")))
        }
    }
}

/// 串发建连（会话域/低频域恒单腿）：全局认领保证同 IP 同时只一条腿；只建新的不查池。
async fn dial_h2_race(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<H2Upstream, String>>(4);
    // 单腿串发：候选按游标+延迟序逐个试。
    tokio::spawn({
        let host = host.to_string();
        let log2 = log.clone();
        async move {
            let r = h2_dial(&host, &log2, &[]).await;
            let _ = tx.send(r).await;
        }
    });
    (log)(&format!(
        "[建连] {host} 单通道({})",
        single_channel_reason(host_class(host))
    ));
    // 等串发结果用绝对硬窗（同 BUILD_WAIT_SECS）；串发独立跑，超窗只影响本请求。
    let dl = tokio::time::Instant::now() + Duration::from_secs(BUILD_WAIT_SECS);
    let mut last: Option<String> = None;
    let won = loop {
        match tokio::time::timeout_at(dl, rx.recv()).await {
            Err(_) => {
                return Err(format!("串发建连硬窗({}s)耗尽, 走兜底", BUILD_WAIT_SECS))
            }
            Ok(Some(Ok(up))) => break up,
            Ok(Some(Err(e))) => last = Some(e),
            Ok(None) => return Err(last.unwrap_or_else(|| "串发建连全败".into())),
        }
    };
    // 晚成腿已自入库，不等不补。
    drop(rx);
    Ok(won)
}

/// 建连统一入口：串发全灭冷却中快速失败，调用方走兜底。
pub async fn dial_upstream(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    if SERIAL_COOL.open(host) {
        return Err("串发冷却中(全灭后 30s 内), 走兜底".to_string());
    }
    let targets =
        route::dial_targets(host).ok_or_else(|| format!("域名不在路由表({host})"))?;
    if targets.is_empty() {
        return Err(format!("{host} 候选 IP 全部在边冷却中, 走 fallback"));
    }
    // 内容域/下载域：多路竞速首胜即收；其余单腿串发。
    if matches!(
        host_class(host),
        HostClass::Content | HostClass::Download
    ) {
        return race_build(host, log).await;
    }
    dial_h2_race(host, log).await
}

/// 表外域名建通道（镜像站）：真 SNI + 证书不校验 + 固定 h2，并发拨候选取最快。
/// 先拨调用方给的候选 IP（池子 memo 记忆），全灭再 DoH 现取新 IP 重拨一轮。
/// 返回 (入池通道, 本轮实际参拨的候选, 拨败 IP)——记忆簿记归池子。
pub(crate) async fn dial_by_name(
    host: &str,
    ips: &[String],
    log: &LogFn,
) -> Result<(H2Upstream, Vec<String>, Vec<String>), String> {
    // 先拨 memo 候选（若有）。
    if !ips.is_empty() {
        match dial_name_race(host, ips, log).await {
            Ok((up, failed)) => return Ok((up, ips.to_vec(), failed)),
            Err((failed, e)) => {
                (log)(&format!("[建连] {host} 候选 {failed:?} 全灭: {e}"));
            }
        }
    }
    // 全灭 → 聚合解析入口现取（内部并发：系统 DNS + 三家 DoH 取 IP，同时问 ECH；此处只用 IP），封顶 8 个重拨一轮。
    let fresh: Vec<String> = resolve::resolve(host)
        .await
        .ips
        .into_iter()
        .map(|a| a.ip().to_string())
        .take(8)
        .collect();
    if fresh.is_empty() {
        return Err(format!("{host} 系统 DNS 与 DoH 均未给出可用地址"));
    }
    (log)(&format!("[建连] {host} DoH 现取 {} 个候选", fresh.len()));
    match dial_name_race(host, &fresh, log).await {
        Ok((up, failed)) => Ok((up, fresh, failed)),
        Err((failed, e)) => {
            (log)(&format!("[建连] {host} 候选 {failed:?} 全灭: {e}"));
            Err(e)
        }
    }
}

/// 并发拨一组候选（真 SNI），首个建成的入池即胜；失败 IP 收集返回。
async fn dial_name_race(
    host: &str,
    ips: &[String],
    log: &LogFn,
) -> Result<(H2Upstream, Vec<String>), (Vec<String>, String)> {
    use futures_util::future::select_all;
    let mut futs: Vec<_> = ips
        .iter()
        .map(|ip| {
            let ip = ip.clone();
            let host = host.to_string();
            let log = log.clone();
            Box::pin(async move {
                let tls = hands::dial_one_sni(&ip, &host)
                    .await
                    .map_err(|e| (ip.clone(), format!("{ip} 拨号失败({e})")))?;
                hands::require_alpn_h2(match &tls {
                    hands::Dialed::Tls(t) => t,
                    hands::Dialed::Plain(_) => unreachable!("dial_one_sni 恒 TLS"),
                }, &ip).map_err(|e| (ip.clone(), e))?;
                let up = h2_from_dialed(&host, tls, &ip, &log)
                    .await
                    .map_err(|e| (ip.clone(), format!("{ip} h2 失败({e})")))?;
                Ok((ip, up))
            })
        })
        .collect();
    let mut failed: Vec<String> = Vec::new();
    loop {
        let (res, _idx, rest) = select_all(futs).await;
        match res {
            Ok((won_ip, up)) => {
                (log)(&format!("[建连] {host} by-name 首胜 {won_ip}, 入池"));
                let up = ledger::store_h2(&won_ip, up);
                return Ok((up, failed));
            }
            Err((ip, e)) => {
                (log)(&format!("[建连] {host} 候选 {ip} 拨号失败: {e}"));
                failed.push(ip);
                futs = rest;
                if futs.is_empty() {
                    return Err((failed, e));
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/robot/mod.rs"]
mod tests;
