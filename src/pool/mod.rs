//! 连接池：通道收录/门房分配/闲置焚毁，统一入口 get_or_build；造通道归机器人，本层只存货接申请。
pub mod ledger;

use crate::util::LogFn;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::robot::route;
pub use crate::robot::hands::cursor_note;

/// 测试专用串行锁：路由表/串发表为进程级全局态。
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

/// 装载落盘已搬进机器人，测试仍从本模块按旧名字取用，保持用例不改路径。
#[cfg(test)]
pub(crate) use crate::robot::route_store::{
    build_node, encode_routes, install_seed_routes, parse_routes_tolerant, seed_db, serial_load,
};


/* ---------- 通道池统一入口 ---------- */

/// per-host 建造锁：未命中只放一个进拨号，等锁者重查池骑现成的。
static BUILD_LOCKS: std::sync::OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    std::sync::OnceLock::new();

/// 建造等待上界 15s（盖过 RACE_WINDOW 8s + h2 握手 5s + 余量），建造本身也受此限。
pub(crate) const BUILD_WAIT_SECS: u64 = 15;

/// 建造锁表容量（按 host 建键）：防止常驻进程只涨不降。
const BUILD_LOCK_CAP: usize = 1024;

fn build_lock(host: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut g = BUILD_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if g.len() >= BUILD_LOCK_CAP {
        // 只留 Arc 引用计数 > 1 的锁（有人正在等/在建）。
        g.retain(|_, l| Arc::strong_count(l) > 1);
    }
    g.entry(host.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// 排队等建造锁：窗口已尽/等锁超时统一报错；成功返回守卫，持锁期间才准拨号。
async fn wait_turn<'a>(
    host: &str,
    gate: &'a Arc<tokio::sync::Mutex<()>>,
    deadline: Instant,
    tail: &str,
) -> Result<tokio::sync::MutexGuard<'a, ()>, String> {
    let wait = deadline.saturating_duration_since(Instant::now());
    if wait.is_zero() {
        return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s){tail}"));
    }
    match tokio::time::timeout(wait, gate.lock()).await {
        Ok(g) => Ok(g),
        Err(_) => Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s){tail}")),
    }
}

/// 通道获取统一入口：取→建→溢出，来源对调用方不可见；fresh 仅用于失败归因。
pub async fn get_or_build(
    host: &str,
    log: &LogFn,
) -> Result<(crate::pool::ledger::H2Upstream, bool), String> {
    let Some(targets) = route::dial_targets(host) else {
        return Err(format!("域名不在路由表({host})"));
    };
    if targets.is_empty() {
        return Err(format!("{host} 候选 IP 全部在边冷却中"));
    }

    // 池里按 host 使用说明找到通道就复用（含满载，h2 会在服务端配额上排队）。
    if let Some(up) = ledger::cached_for_host(host) {
        return Ok((up, false));
    }

    // 池空排队等在途建造：锁队列即建造登记簿，唤醒后双检、前一位失败则顶上；每人 15s 上界。
    let gate = build_lock(host);
    let deadline = Instant::now() + Duration::from_secs(BUILD_WAIT_SECS);
    loop {
        if let Some(up) = ledger::cached_for_host(host) {
            return Ok((up, false)); // 排队期间被喂饱了
        }
        let _guard = wait_turn(host, &gate, deadline, ", 走兜底").await?;
        // 双检：轮到我时前一位可能刚建成。
        if let Some(up) = ledger::cached_for_host(host) {
            return Ok((up, false));
        }
        // 建造（内容域竞速/其余串发）也受同一硬窗；串发超窗只影响本请求。
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s), 走兜底"));
        }
        match tokio::time::timeout(remain, crate::robot::dial_upstream(host, log)).await {
            Ok(Err(e)) if e == crate::robot::ERR_ALL_CLAIMED => {
                // 候选全被别的 host 在拨：松锁，50ms 后重查。
                drop(_guard);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Ok(r) => return Ok((r?, true)),
            Err(_) => {
                return Err(format!(
                    "{host} 建造总窗超时({BUILD_WAIT_SECS}s), 走兜底(串发后台继续)"
                ));
            }
        }
    }
}

/// 统一失败记账：摘通道（有 id 才摘）+ 清游标 + 该 IP 延迟清 0 沉底；三步顺序执行。
pub async fn note_failure(host: &str, ip: &str, id: Option<u64>) {
    if let Some(id) = id {
        ledger::drop_h2_id(id);
    }
    crate::robot::hands::cursor_clear(host);
    route::set_latency(ip, 0);
}

#[cfg(test)]
#[path = "../tests/pool/dial_tests.rs"]
mod dial_tests;

#[cfg(test)]
#[path = "../tests/pool/mod.rs"]
mod tests;
