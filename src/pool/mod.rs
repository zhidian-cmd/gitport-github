//! 连接池：通道收录/门房分配/闲置焚毁，统一入口 get_or_build；登记处 route.rs 在侧。
//! 造通道归机器人（src/robot/），本层只存货接申请。
pub mod edges;
pub mod ledger;
pub mod route;

use crate::util::{lock, LogFn};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 路由表文件名：ips 节点实测数据，手改入口。
const ROUTES_FILE: &str = "routes.json";

const SEEDS_JSON: &str = include_str!("seeds.json");

/// 种子用途：全新安装引导、routes.json 坏损时整表重建。
fn seed_db() -> TopoDoc {
    let Some((doc, _)) = parse_routes_tolerant(SEEDS_JSON, None) else {
        return TopoDoc::default();
    };
    doc
}

pub use crate::robot::hands::cursor_note;

/// 测试专用串行锁：路由表/串发表为进程级全局态。
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

static SERIAL_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static SERIAL_LOG: Mutex<Option<LogFn>> = Mutex::new(None);

/// 路由表文档：ips 实测数据 + content 名单 + memo 运行记忆（路由行由节点 hosts 并集自动派生）。
#[derive(Default)]
struct TopoDoc {
    ips: Vec<route::IpSpec>,
    content: Vec<String>,
    /// 运行记忆：表外域名 → 候选 IP（DoH 解析结果落盘，拨号直用）。
    memo: Vec<(String, Vec<String>)>,
}

/// 容错解析：坏段只丢该段；salvaged = 有段被丢弃，调用方备份原文件。
fn parse_routes_tolerant(raw: &str, log: Option<&LogFn>) -> Option<(TopoDoc, bool)> {
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = root.as_object()?;
    let mut doc = TopoDoc::default();
    let mut salvaged = false;

    // ips：节点实测数据。
    if let Some(ips) = obj.get("ips") {
        match serde_json::from_value::<Vec<route::IpSpec>>(ips.clone()) {
            Ok(v) => doc.ips = v,
            Err(e) => {
                salvaged = true;
                if let Some(l) = log {
                    l(&format!("[串发] routes.json ips 段写坏({e}), 该段丢弃"));
                }
            }
        }
    }

    // routes：只认 content 名单 {"content": [域名...]}。session/download 段与
    // 扁平/旧数组格式全停读——路由行由 ips 段节点 hosts 自动派生，session 不再手记。
    if let Some(serde_json::Value::Object(map)) = obj.get("routes") {
        for (key, value) in map {
            if key == "content" {
                if let serde_json::Value::Array(hosts) = value {
                    for h in hosts {
                        match h.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(host) => {
                                if doc.content.iter().any(|c| c == host) {
                                    salvaged = true;
                                    if let Some(l) = log {
                                        l(&format!("[串发] routes[content] 重复域名 {host}, 该行丢弃"));
                                    }
                                    continue;
                                }
                                doc.content.push(host.to_string());
                            }
                            None => {
                                salvaged = true;
                                if let Some(l) = log {
                                    l(&format!("[串发] routes[content] 有空域名, 该行丢弃"));
                                }
                            }
                        }
                    }
                } else {
                    salvaged = true;
                    if let Some(l) = log {
                        l("[串发] routes[content] 格式不对, 该段丢弃");
                    }
                }
            } else {
                // 旧分组 session/download、扁平键、其他手写段：一律停读不炸。
                if let Some(l) = log {
                    l(&format!("[串发] routes.json routes[{key}] 段已停读(行由 ips 段自动派生)"));
                }
            }
        }
    }

    // memo：运行记忆，host 为键、ip 数组为值；坏行丢弃，单 host 封顶 8 个 IP。
    if let Some(serde_json::Value::Object(map)) = obj.get("memo") {
        for (host, ips) in map {
            let host = host.trim();
            if host.is_empty() {
                salvaged = true;
                continue;
            }
            let Some(list) = ips.as_array() else {
                salvaged = true;
                if let Some(l) = log {
                    l(&format!("[串发] memo[{host}] 格式不对, 该行丢弃"));
                }
                continue;
            };
            let ips: Vec<String> = list
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
                .take(8)
                .collect();
            if ips.is_empty() {
                salvaged = true;
                continue;
            }
            doc.memo.push((host.to_ascii_lowercase(), ips));
        }
        doc.memo.sort_by(|a, b| a.0.cmp(&b.0));
    }

    // mirrors*（含裸 mirrors/mirrors_big/mirrors_small）全是旧格式残留：
    // 镜像唯一真源是 settings.workerMirrors 注册表，一律停读。
    for k in obj.keys() {
        if k.starts_with("mirrors") {
            if let Some(l) = log {
                l(&format!("[串发] routes.json {k} 段已停读(旧格式), 镜像按注册表重建"));
            }
        }
    }
    // 测速值兼容：顶层旧键 {ip: ms} 迁移到节点标量（IpSpec.latency）；新布局自带节点标量。
    if let Some(serde_json::Value::Object(map)) = obj.get("latency") {
        for spec in &mut doc.ips {
            let ip = spec.ip.trim().to_string();
            if let Some(v) = map.get(&ip).and_then(|x| x.as_u64()) {
                spec.latency = Some(v);
            }
        }
    }
    Some((doc, salvaged))
}

/// 落盘：ips 实测数据 + content 名单（路由行由节点 hosts 自动派生，不落盘）。
fn encode_routes() -> String {
    let mut parts: Vec<String> = Vec::new();

    // 测速值跟节点走：单 IP 一标量，未测(0)不写。
    let snapshot = route::nodes_snapshot();
    let nodes: Vec<String> = snapshot
        .iter()
        .map(|n| {
            let hosts: Vec<String> = n.hosts.iter().map(json_of).collect();
            let mut fields: Vec<String> = vec![
                format!("      \"ip\": {}", json_of(&n.raw)),
                format!("      \"hosts\": [{}]", hosts.join(", ")),
            ];
            let ms = n.latency.load(Ordering::Relaxed);
            if ms > 0 {
                fields.push(format!("      \"latency\": {}", ms));
            }
            if let Some(ech) = &n.ech {
                fields.push(format!("      \"ech\": {}", json_of(ech)));
            }
            format!("    {{\n{}\n    }}", fields.join(",\n"))
        })
        .collect();
    parts.push(format!("  \"ips\": [\n{}\n  ]", nodes.join(",\n")));

    // routes 只记 content 名单：查到 = 内容域，查不到 = 会话域（行由 ips 段派生）。
    let keys = route::content_keys_snapshot();
    if !keys.is_empty() {
        let list: Vec<String> = keys.iter().map(json_of).collect();
        parts.push(format!("  \"routes\": {{\n    \"content\": [{}]\n  }}", list.join(", ")));
    }

    // memo 运行记忆：host 为键一行一 host（与 ips 段逐字段排版区分），人手可编辑。
    let memo = memo_snapshot();
    if !memo.is_empty() {
        let lines: Vec<String> = memo
            .iter()
            .map(|(host, ips)| {
                let list: Vec<String> = ips.iter().map(json_of).collect();
                format!("    {}: [{}]", json_of(host), list.join(", "))
            })
            .collect();
        parts.push(format!("  \"memo\": {{\n{}\n  }}", lines.join(",\n")));
    }

    format!("{{\n{}\n}}\n", parts.join(",\n"))
}

fn json_of<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("JSON 序列化不会失败")
}

/// routes.json 写盘互斥。
static ROUTES_SAVE_LOCK: Mutex<()> = Mutex::new(());

/* ---------- memo 运行记忆（表外域名 → 候选 IP）---------- */

/// memo 内存态：加载时从 routes.json memo 段播种（外加 settings.dnsMemo 一次性迁移）。
static MEMO: std::sync::OnceLock<Mutex<HashMap<String, Vec<String>>>> = std::sync::OnceLock::new();

fn memo_lock() -> std::sync::MutexGuard<'static, HashMap<String, Vec<String>>> {
    lock(MEMO.get_or_init(|| Mutex::new(HashMap::new())))
}

/// 单 host 候选封顶（与解析段一致）。
const MEMO_IPS_CAP: usize = 8;
/// memo 总量上限（host 数）：下载来源 = 镜像注册表，自然有界，这里只防失控。
const MEMO_HOSTS_CAP: usize = 64;

fn memo_snapshot() -> Vec<(String, Vec<String>)> {
    let mut v: Vec<(String, Vec<String>)> = memo_lock().iter().map(|(k, i)| (k.clone(), i.clone())).collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// 记忆查询：无记录返回空。
pub(crate) fn memo_ips(host: &str) -> Vec<String> {
    memo_lock().get(host).cloned().unwrap_or_default()
}

/// 写入/更新一个 host 的候选（变化才写盘）。
fn memo_put(host: &str, ips: Vec<String>) {
    let mut g = memo_lock();
    if g.get(host) == Some(&ips) {
        return;
    }
    if g.len() >= MEMO_HOSTS_CAP && !g.contains_key(host) {
        g.clear(); // 纯加速用途，满则整表重来
    }
    g.insert(host.to_string(), ips.into_iter().take(MEMO_IPS_CAP).collect());
    drop(g);
    save_routes_now();
}

/// 淘汰一个拨败 IP；剔空整条移除（变化才写盘）。
fn memo_evict(host: &str, ip: &str) {
    let mut g = memo_lock();
    let Some(list) = g.get_mut(host) else { return };
    let before = list.len();
    list.retain(|x| x != ip);
    if list.len() == before {
        return;
    }
    if list.is_empty() {
        g.remove(host);
    }
    drop(g);
    save_routes_now();
}

/// 旧 settings.dnsMemo 一次性迁移：读 settings.json 的 dnsMemo 键并入 memo。
/// 此后 settings 不再写该键（下次保存自然消失）。
fn migrate_legacy_dns_memo() {
    let Some(dir) = lock(&SERIAL_DIR).clone() else { return };
    let path = dir.join("settings.json");
    let Ok(raw) = std::fs::read_to_string(&path) else { return };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else { return };
    let Some(serde_json::Value::Object(map)) = v.get("dnsMemo") else { return };
    let mut g = memo_lock();
    let mut migrated = 0usize;
    for (host, ips) in map {
        if g.contains_key(host) {
            continue; // memo 已有：以 routes.json 为准
        }
        let Some(list) = ips.as_array() else { continue };
        let ips: Vec<String> = list
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .take(MEMO_IPS_CAP)
            .collect();
        if !ips.is_empty() {
            g.insert(host.clone(), ips);
            migrated += 1;
        }
    }
    drop(g);
    if migrated > 0 {
        if let Some(l) = lock(&SERIAL_LOG).as_ref() {
            l(&format!("[串发] settings.dnsMemo 迁移 {migrated} 条进 routes.json memo 段"));
        }
    }
}

fn write_routes_file(path: &Path) {
    let _guard = ROUTES_SAVE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let data = encode_routes();
    if let Err(e) = crate::fsx::write_atomic(path, data.as_bytes()) {
        // 写盘失败必须留一行日志。
        if let Some(l) = lock(&SERIAL_LOG).as_ref() {
            l(&format!("[串发] routes.json 写盘失败: {e}"));
        }
    }
}

fn routes_path() -> PathBuf {
    let dir = lock(&SERIAL_DIR)
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    dir.join(ROUTES_FILE)
}

/// 立即把内存表（含 latency 回流）落盘，冷启动保留延迟基线。
pub fn save_routes_now() {
    write_routes_file(&routes_path());
}

pub fn serial_load(data_dir: &Path, last_ip: Vec<(String, String)>, log: Option<LogFn>) {
    *lock(&SERIAL_DIR) = Some(data_dir.to_path_buf());
    *lock(&SERIAL_LOG) = log.clone();
    let path = routes_path();

    // 启动唯一数据源 = 磁盘 routes.json：读得到就照单全收，不打种子补丁。
    let raw = std::fs::read_to_string(&path).ok();
    let parsed = raw
        .as_deref()
        .and_then(|b| parse_routes_tolerant(b, log.as_ref()));
    // 健康 = ips 非空即可：行由节点 hosts 派生，content 名单只是标注，缺了也能装表
    // （全按会话域对待），不因名单缺失重建抹掉手调节点。
    let healthy = parsed.as_ref().is_some_and(|(d, salvaged)| !*salvaged && !d.ips.is_empty());

    // memo 与表健康无关：先取出（无论表坏不坏，解析出的记忆照单全收）。
    let parsed_memo = parsed.as_ref().map(|(d, _)| d.memo.clone()).unwrap_or_default();
    let mut doc = if healthy {
        parsed.expect("healthy 已确认有解析结果").0
    } else {
        // 读不到（文件缺失/IO 失败/解析失败/段坏或缺）：备份原文件，按内置种子重建并写盘。
        let why = match (&raw, &parsed) {
            (None, _) => "文件读不到",
            (Some(_), None) => "解析失败",
            (Some(_), Some((_, true))) => "有段写坏",
            (Some(_), Some(_)) => "无 ips 节点",
        };
        if let Some(l) = log.as_ref() {
            l(&format!("[串发] routes.json {why}, 按内置种子重建并写盘"));
        }
        if raw.is_some() && std::fs::copy(&path, path.with_extension("json.bak")).is_ok() {
            if let Some(l) = log.as_ref() {
                l("[串发] 原文件已备份为 routes.json.bak");
            }
        }
        let seeds = seed_db();
        TopoDoc {
            ips: seeds.ips,
            content: seeds.content,
            memo: Vec::new(),
        }
    };
    doc.memo = parsed_memo;

    let mut nodes = Vec::with_capacity(doc.ips.len());
    let mut dropped = 0usize;
    for spec in doc.ips.drain(..) {
        let ip = spec.ip.clone();
        match build_node(spec) {
            Ok(n) => nodes.push(n),
            Err(e) => {
                dropped += 1;
                if let Some(l) = log.as_ref() {
                    l(&format!("[串发] ips[{ip}] 丢弃: {e}"));
                }
            }
        }
    }
    // 健康表里的坏行也当内容坏：备份 + 写回清理后的表。
    if dropped > 0 && !path.with_extension("json.bak").exists() {
        if std::fs::copy(&path, path.with_extension("json.bak")).is_ok() {
            if let Some(l) = log.as_ref() {
                l("[串发] 原文件已备份为 routes.json.bak");
            }
        }
    }
    let need_write = !healthy || dropped > 0;
    route::install(nodes, doc.content);
    crate::robot::hands::serial_install(&last_ip);
    // memo 播种：routes.json memo 段 + 旧 settings.dnsMemo 一次性迁移。
    {
        let mut g = memo_lock();
        for (host, ips) in doc.memo {
            g.insert(host, ips);
        }
    }
    migrate_legacy_dns_memo();
    // 只有读不到/内容坏才写盘；健康启动一个字节都不动（迁移落盘除外）。
    if need_write {
        write_routes_file(&path);
    }
}

/// IpSpec → 运行时节点：单 IP 节点，latency 跟节点走。
fn build_node(spec: route::IpSpec) -> Result<route::IpNode, String> {
    let ip = spec.ip.trim().to_string();
    // 点分 IPv4 校验交给 std（Ipv4Addr::from_str，对前导零更严——路由表机器生成可接受）。
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!(
            "ip {ip:?} 应为单个点分地址(每段 0~255, 范围写法已下线)"
        ));
    }
    let mut hosts = spec.hosts;
    hosts.retain(|k| !k.trim().is_empty());
    hosts
        .iter_mut()
        .for_each(|k| *k = k.trim().trim_end_matches('.').to_ascii_lowercase());
    hosts.dedup();
    if hosts.is_empty() {
        return Err("hosts 为空(节点不服务任何路由键)".to_string());
    }
    Ok(route::IpNode {
        raw: ip.clone(),
        ips: vec![ip],
        hosts,
        latency: AtomicU64::new(spec.latency.unwrap_or(0)),
        ech: spec
            .ech
            .map(|e| e.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty()),
    })
}

/// 测试专用：装种子路由表供不经过 routes.json 的用例。
#[cfg(test)]
pub(crate) fn install_seed_routes() {
    let seeds = seed_db();
    let nodes: Vec<route::IpNode> = seeds
        .ips
        .iter()
        .filter_map(|s| build_node(s.clone()).ok())
        .collect();
    route::install(nodes, seeds.content);
}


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
    let ips: Vec<String> = targets.iter().map(|t| t.ip.clone()).collect();

    // 池里有通道就复用（含满载，h2 会在服务端配额上排队）。
    if let Some(up) = ledger::cached_h2_in(&ips) {
        return Ok((up, false));
    }

    // 池空排队等在途建造：锁队列即建造登记簿，唤醒后双检、前一位失败则顶上；每人 15s 上界。
    let gate = build_lock(host);
    let deadline = Instant::now() + Duration::from_secs(BUILD_WAIT_SECS);
    loop {
        if let Some(up) = ledger::cached_h2_in(&ips) {
            return Ok((up, false)); // 排队期间被喂饱了
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s), 走兜底"));
        }
        let _guard = match tokio::time::timeout(wait, gate.lock()).await {
            Ok(g) => g,
            Err(_) => return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s), 走兜底")),
        };
        // 双检：轮到我时前一位可能刚建成。
        if let Some(up) = ledger::cached_h2_in(&ips) {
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

/// 失败上报：摘通道+记账；新拨游标前移+罚边冷却，骑来的旧通道只摘不罚。
pub fn report_failure(up: &crate::pool::ledger::H2Upstream, host: &str, fresh: bool) {
    use crate::pool::ledger;
    ledger::drop_h2_id(&up.ip, up.id);
    if !fresh {
        return;
    }
    // 先挪游标再拉黑。
    cursor_note(host, &up.ip, false);
    if let Some(row) = route::route_for(host) {
        edges::mark_stall(&up.ip, &row.key);
    }
}

/// 表外域名失败上报：摘通道 + 淘汰该 IP 的 memo 记忆（下次建连 DoH 现取）。
pub fn report_failure_by_name(up: &crate::pool::ledger::H2Upstream, host: &str) {
    crate::pool::ledger::drop_h2_id(&up.ip, up.id);
    memo_evict(host, &up.ip);
}

/// 通道获取总入口：路由表内走表内建连（竞速/串发），表外（镜像站）走 by-name。
/// 返回 (通道, 是否本次新建)——fresh 仅用于失败归因。
pub async fn channel_for(
    host: &str,
    log: &LogFn,
) -> Result<(crate::pool::ledger::H2Upstream, bool), String> {
    if route::dial_targets(host).is_some() {
        get_or_build(host, log).await
    } else {
        get_or_build_by_name(host, log).await.map(|u| (u, true))
    }
}

/// 表外域名（镜像站）通道统一入口：memo 记忆直取 → 建造锁去重 → robot by-name 建。
pub async fn get_or_build_by_name(
    host: &str,
    log: &LogFn,
) -> Result<crate::pool::ledger::H2Upstream, String> {
    let mut ips = memo_ips(host);
    if let Some(up) = (!ips.is_empty()).then(|| ledger::cached_h2_in(&ips)).flatten() {
        return Ok(up);
    }
    // 建造锁去重：同 host 并发申请只放一个进拨号，等锁者骑现成的。
    let gate = build_lock(host);
    let deadline = Instant::now() + Duration::from_secs(BUILD_WAIT_SECS);
    loop {
        ips = memo_ips(host);
        if let Some(up) = (!ips.is_empty()).then(|| ledger::cached_h2_in(&ips)).flatten() {
            return Ok(up);
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s)"));
        }
        let _guard = match tokio::time::timeout(wait, gate.lock()).await {
            Ok(g) => g,
            Err(_) => return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s)")),
        };
        ips = memo_ips(host);
        if let Some(up) = (!ips.is_empty()).then(|| ledger::cached_h2_in(&ips)).flatten() {
            return Ok(up);
        }
        // 让 robot 建（memo 候选先拨，全灭 DoH 现取）；成败簿记回 memo。
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(format!("{host} 建造总窗超时({BUILD_WAIT_SECS}s)"));
        }
        match tokio::time::timeout(remain, crate::robot::dial_by_name(host, &ips, log)).await {
            Ok(Ok((up, used, failed))) => {
                for ip in &failed {
                    memo_evict(host, ip);
                }
                if ips.is_empty() || used != ips {
                    memo_put(host, used);
                }
                return Ok(up);
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(format!("{host} 建造总窗超时({BUILD_WAIT_SECS}s), 串发后台继续"));
            }
        }
    }
}


#[cfg(test)]
#[path = "../tests/pool/dial_tests.rs"]
mod dial_tests;

#[cfg(test)]
#[path = "../tests/pool/mod.rs"]
mod tests;
