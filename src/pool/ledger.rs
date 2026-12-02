//! h2 通道账本：池按 IP 记账、门房挑最闲、新连接收录合并、看护任务闲置焚毁。
//! 搭建归机器人（src/robot/），本文件只管"存货与分配"。

use crate::util::{lock, now_ms, LogFn};
use bytes::Bytes;
use h2::client::SendRequest;
use std::collections::HashMap;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

/// 池按 IP 记账：一条连接供该 IP 所有路由键共用（v2 复用单元 = IP）。
#[derive(Clone)]
pub struct H2Upstream {
    pub ip: String,
    /// 进程内唯一 ID：驱动结束时按它自摘出池。
    pub id: u64,
    /// 建连 host：会话域靠它认自建通道。
    pub owner: Option<String>,
    /// 服务端在 SETTINGS 里下发的并发上限（`MAX_CONCURRENT_STREAMS`）。
    pub max_streams: u32,
    /// 在途流数：发请求 +1、流收尾 -1；选路按占用率挑最闲的。
    pub inflight: Arc<AtomicU32>,
    /// 溢出临时通道：句柄不外发，在途归零即被驱动掐断。
    pub overflow: bool,
    /// 主动关闭信号：竞速落败腿靠它立刻断开。
    pub close: Arc<tokio::sync::Notify>,
    pub(crate) send: SendRequest<Bytes>,
}

/// 通道 id 发号器：进程内唯一，驱动按它自摘出池。
pub(crate) static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// 一条连接 + 最近使用时刻。
pub(crate) struct ConnSlot {
    pub(crate) up: H2Upstream,
    /// 该连接最后使用时刻（开流刷新），闲置焚毁计时按它算。
    pub(crate) last_used: u64,
}

static CONN_POOL: std::sync::OnceLock<Mutex<HashMap<String, Vec<ConnSlot>>>> = std::sync::OnceLock::new();
pub(crate) fn conn_pool() -> &'static Mutex<HashMap<String, Vec<ConnSlot>>> {
    CONN_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn now_secs() -> u64 {
    now_ms() / 1000
}

/// 门房：在给定 IP 里按占用率挑最闲的。
pub(crate) fn pick(ips: &[String]) -> Option<H2Upstream> {
    let mut g = lock(conn_pool());
    // (分数, 是否顶到并发上限, 连接)
    let mut cands: Vec<(f64, bool, H2Upstream)> = Vec::new();
    for ip in ips {
        let Some(h) = g.get_mut(ip) else { continue };
        for c in h.iter() {
            // 溢出临时通道句柄只归触发者，不外发。
            if c.up.overflow {
                continue;
            }
            let inflight = c.up.inflight.load(std::sync::atomic::Ordering::Relaxed);
            let cap = c.up.max_streams.max(1);
            let score = channel_score(inflight, cap);
            cands.push((score, inflight >= cap, c.up.clone()));
        }
    }
    if cands.is_empty() {
        return None;
    }
    // 优先未顶上限者；全满时按分数取队首（h2 会在服务端配额上排队）。
    let any_free = cands.iter().any(|c| !c.1);
    let pick = cands
        .iter()
        .enumerate()
        .filter(|(_, c)| !any_free || !c.1)
        .min_by(|a, b| a.1.0.total_cmp(&b.1.0))
        .map_or(0, |(i, _)| i);
    Some(cands.remove(pick).2)
}

/// 在给定 IP 集合里取活连接：按占用率挑最闲的那条。
pub fn cached_h2_in(ips: &[String]) -> Option<H2Upstream> {
    pick(ips)
}

/// 通道打分（pick/channels_for 共用）：占用率最小者胜；调用方须已持 conn_pool 锁。
fn channel_score(inflight: u32, cap: u32) -> f64 {
    (inflight as f64 + 1.0) / cap as f64
}

/// 该 IP 池内现成常编通道（竞速并集排名参赛用）；溢出通道不算。
pub(crate) fn pooled_normal(ip: &str) -> Option<H2Upstream> {
    let g = lock(conn_pool());
    g.get(ip)?
        .iter()
        .find(|c| !c.up.overflow)
        .map(|c| c.up.clone())
}

/// 新连接入库唯一入口：同 IP 只留一条，后到作废返现成的。
pub fn store_h2(ip: &str, up: H2Upstream) -> H2Upstream {
    let mut g = lock(conn_pool());
    let h = g.entry(ip.to_string()).or_default();
    // 同 IP 通道上限恒 1（同 IP 溢出例外）。
    let cap = 1usize;
    // 常驻名额按非溢出通道算，溢出不占名额。
    let normal_cnt = h.iter().filter(|c| !c.up.overflow).count();
    if !up.overflow && normal_cnt >= cap {
        // 满员落选连接当场关闭，调用方拿池里现成那条；Notify 许可必达。
        up.close.notify_one();
        // 找正编通道而非列表头（头可能是溢出的）。
        if let Some(c) = h.iter().find(|c| !c.up.overflow) {
            return c.up.clone();
        }
        // 理论不可达：真到了就扶正新连接。
        let keep = up.clone();
        h.push(ConnSlot { up, last_used: now_secs() });
        return keep;
    }
    if up.overflow && h.iter().any(|c| c.up.overflow) {
        // 每 IP 至多一条溢出：再来的关掉、递回正编。
        if let Some(c) = h.iter().find(|c| !c.up.overflow) {
            up.close.notify_one();
            return c.up.clone();
        }
        // 正编被摘光只剩溢出：扶正新连接、关旧溢出。
        for c in h.iter().filter(|c| c.up.overflow) {
            c.up.close.notify_one();
        }
        h.retain(|c| !c.up.overflow);
        let mut normal = up.clone();
        normal.overflow = false;
        let keep = normal.clone();
        h.push(ConnSlot { up: normal, last_used: now_secs() });
        return keep;
    }
    let keep = up.clone();
    h.push(ConnSlot {
        up,
        last_used: now_secs(),
    });
    keep
}

/// 按连接 id 精确摘除，摘后必须 notify 驱动自退出（重复 notify 无害）。
pub fn drop_h2_id(ip: &str, id: u64) {
    let close = {
        let mut g = lock(conn_pool());
        let mut found = None;
        if let Some(h) = g.get_mut(ip) {
            if let Some(pos) = h.iter().position(|c| c.up.id == id) {
                found = Some(h.remove(pos).up.close.clone());
            }
            if h.is_empty() {
                g.remove(ip);
            }
        }
        found
    };
    if let Some(c) = close {
        c.notify_one();
    }
}

/// 只有 IP 无句柄时用：查到 id 交 drop_h2_id 摘除。
pub fn drop_h2(ip: &str) {
    let id = {
        let g = lock(conn_pool());
        g.get(ip).and_then(|h| h.first()).map(|c| c.up.id)
    };
    if let Some(id) = id {
        drop_h2_id(ip, id);
    }
}

/// 状态行快照：池内通道按 owner 归组，返回 (host, [(ip, 在途流, 流上限, 空闲秒)])，host 稳定排序。
pub(crate) fn channels_snapshot() -> Vec<(String, Vec<(String, u32, u32, u64)>)> {    let mut groups: std::collections::HashMap<String, Vec<(String, u32, u32, u64)>> =
        std::collections::HashMap::new();
    {
        let g = lock(conn_pool());
        for (ip, h) in g.iter() {
            for c in h.iter() {
                let host = c.up.owner.clone().unwrap_or_else(|| ip.clone());
                let idle = now_secs().saturating_sub(c.last_used);
                let inflight = c.up.inflight.load(std::sync::atomic::Ordering::Relaxed);
                groups
                    .entry(host)
                    .or_default()
                    .push((ip.clone(), inflight, c.up.max_streams.max(1), idle));
            }
        }
    }
    let mut out: Vec<(String, Vec<(String, u32, u32, u64)>)> = groups.into_iter().collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// 驱动清扫用：(闲置秒数, 在途流数, 是否溢出)；不在池里 = (0,0,false)。
fn conn_probe_state(ip: &str, id: u64) -> (u64, u32, bool) {
    let g = lock(conn_pool());
    match g.get(ip).and_then(|h| h.iter().find(|c| c.up.id == id)) {
        Some(c) => (
            now_secs().saturating_sub(c.last_used),
            c.up.inflight.load(std::sync::atomic::Ordering::Relaxed),
            c.up.overflow,
        ),
        None => (0, 0, false),
    }
}

/// 一条连接 = 一个任务：持续 poll conn，关闭信号或闲置 20s 即焚；断开日志只给会话域。
pub(crate) struct ConnDriver<T> {
    pub(crate) ip: String,
    pub(crate) id: u64,
    pub(crate) conn: h2::client::Connection<T, Bytes>,
    pub(crate) session: bool,
    /// 竞速落败腿：收到即断开，不等闲置超时。
    pub(crate) close: Arc<tokio::sync::Notify>,
    pub(crate) log: LogFn,
}

pub(crate) fn spawn_conn_driver<T>(d: ConnDriver<T>)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ConnDriver {
        ip,
        id,
        conn,
        session,
        close,
        log,
    } = d;
    tokio::spawn(async move {
        let mut conn = Box::pin(conn);
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.tick().await; // interval 首拍立即完成，吞掉
        let why: &str = 'keep: loop {
            enum Step {
                ConnEnd,
                Close,
                Sweep,
            }
            let step = tokio::select! {
                _ = &mut conn => Step::ConnEnd,
                _ = close.notified() => Step::Close,
                _ = tick.tick() => Step::Sweep,
            };
            match step {
                Step::ConnEnd => break 'keep "对端关闭",
                Step::Close => break 'keep "主动关闭",
                Step::Sweep => {
                    // 溢出在途归零即焚，普通通道闲置 20s 即焚（在途非零不算闲置）。
                    let (idle, inflight, overflow) = conn_probe_state(&ip, id);
                    if overflow && inflight == 0 {
                        break 'keep "溢出通道用毕回收";
                    }
                    if inflight == 0 && idle >= crate::config::CONN_IDLE_RETIRE_SECS {
                        break 'keep "闲置用毕丢弃";
                    }
                }
            }
        };
        // 唯一出口：按 id 自摘（已被摘过则 no-op）。
        drop_h2_id(&ip, id);
        if session {
            // 仅会话域记断开日志。
            log(&format!("[会话通道] {ip}#{id} 断开出池({why}), 下次会话请求重拨"));
        }
    });
}

#[cfg(test)]
#[path = "../tests/server/upstream_conn_slot_tests.rs"]
mod tests;
