//! 连接池：ips×hosts 二部图为唯一权威；内容域竞速取最速，会话/低频域串发（游标驻留/失败前移），统一走 get_or_build。
pub mod dial;
pub mod edges;
pub mod probe;
pub mod route;
pub mod speed;

use crate::util::{lock, LogFn};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// 路由表文件名：ips 节点实测数据，手改入口。
const ROUTES_FILE: &str = "routes.json";

const SEEDS_JSON: &str = include_str!("seeds.json");

/// 种子用途：全新安装引导、给已有表补节点/边（不新建 hosts 行）。
fn seed_db() -> TopoDoc {
    let Some((doc, _)) = parse_routes_tolerant(SEEDS_JSON, None) else {
        return TopoDoc::default();
    };
    doc
}

const SERIAL_MAX_IPS: usize = 512;

struct SerialTab {
    /// TCP 死亡退避 60→300→1800s，拨号成功清除。
    dead: HashMap<String, (Instant, u32)>,
    /// 串发路由（会话域+其他低频域）各一个游标；内容域不记；表序冻结不随游标重排。
    cursor: HashMap<String, String>,
}

/// 串发全灭冷却 30s：全灭后直接走兜底。
pub static SERIAL_COOL: Breaker = Breaker::new(30);

/// 测试专用串行锁：路由表/串发表为进程级全局态。
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

static SERIAL: Mutex<Option<SerialTab>> = Mutex::new(None);
static SERIAL_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static SERIAL_LOG: Mutex<Option<LogFn>> = Mutex::new(None);

/// 路由表文档：ips 实测数据；路由键与分类硬编码在 route.rs，镜像链在注册表。
#[derive(Default)]
struct TopoDoc {
    ips: Vec<route::IpSpec>,
}

/// 容错解析：坏段只丢该段；salvaged = 有段被丢弃，调用方备份原文件。
fn parse_routes_tolerant(raw: &str, log: Option<&LogFn>) -> Option<(TopoDoc, bool)> {
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = root.as_object()?;
    let mut doc = TopoDoc::default();
    let mut salvaged = false;

    // v2 格式：ips（hosts 段已死：路由键硬编码，旧段忽略）。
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

/// 落盘：只写 ips 实测数据。路由键/分类硬编码，镜像链只活在 settings.json 注册表。
fn encode_routes() -> String {
    let mut parts: Vec<String> = Vec::new();

    // 测速值跟节点走：单 IP 一标量，未测(0)不写。
    let snapshot = route::nodes_snapshot();
    let nodes: Vec<String> = snapshot
        .iter()
        .map(|n| {
            let hosts: Vec<String> = n.hosts.iter().map(json_of).collect();
            let mut fields: Vec<String> = vec![
                format!("\"ip\": {}", json_of(&n.raw)),
                format!("\"sni\": {}", json_of(&n.sni)),
                format!("\"verify\": {}", json_of(&n.verify)),
                format!("\"hosts\": [{}]", hosts.join(", ")),
            ];
            let ms = n.latency.load(Ordering::Relaxed);
            if ms > 0 {
                fields.push(format!("\"latency\": {}", ms));
            }
            format!("    {{\n      {}\n    }}", fields.join(",\n      "))
        })
        .collect();
    parts.push(format!("  \"ips\": [\n{}\n  ]", nodes.join(",\n")));

    // 路由键与分类硬编码在 route.rs，routes.json 只落 ips 实测数据。

    format!("{{\n{}\n}}\n", parts.join(",\n"))
}

fn json_of<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("JSON 序列化不会失败")
}

/// routes.json 写盘互斥。
static ROUTES_SAVE_LOCK: Mutex<()> = Mutex::new(());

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
    let raw = std::fs::read_to_string(&path).ok();
    let parsed = raw
        .as_deref()
        .and_then(|b| parse_routes_tolerant(b, log.as_ref()));
    // 有段损坏/整份读不了：先备份原文件再重建（.bak 可恢复）。
    let bak_why = match (&raw, &parsed) {
        (Some(_), None) => Some("解析失败, 本次按种子重建"),
        (Some(_), Some((_, true))) => Some("有段落坏已按种子重建"),
        _ => None,
    };
    if let Some(why) = bak_why {
        if std::fs::copy(&path, path.with_extension("json.bak")).is_ok() {
            if let Some(l) = log.as_ref() {
                l(&format!(
                    "[串发] routes.json {why}, 原文件已备份为 routes.json.bak"
                ));
            }
        }
    }

    let seeds = seed_db();
    let mut doc = match parsed {
        Some((mut d, _)) => {
            // 无 ips 节点（旧格式或残缺）：节点按种子重建。
            if d.ips.is_empty() {
                if let Some(l) = log.as_ref() {
                    l("[串发] routes.json 无 ips 节点(旧格式或残缺), 节点按种子重建");
                }
                if std::fs::copy(&path, path.with_extension("json.bak")).is_ok() {
                    if let Some(l) = log.as_ref() {
                        l("[串发] routes.json 原文件已备份为 routes.json.bak");
                    }
                }
                d.ips = seeds.ips.clone();
            }
            d
        }
        None => TopoDoc {
            ips: seeds.ips.clone(),
        },
    };
    topup_from_seeds(&mut doc, &seeds, log.as_ref());

    let mut nodes = Vec::with_capacity(doc.ips.len());
    let mut dropped = 0usize;
    for spec in doc.ips.into_iter() {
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
    // 只有真有行被丢弃才备份；健康表启动不留备份。
    if dropped > 0 && !path.with_extension("json.bak").exists() {
        let _ = std::fs::copy(&path, path.with_extension("json.bak"));
    }
    route::install(nodes);

    let mut tab = SerialTab {
        dead: HashMap::new(),
        cursor: HashMap::new(),
    };
    // 游标圈预写空记号，settings.last_ip 非空值覆盖（表外键丢弃）。
        for key in route::cursor_keys() {
        tab.cursor.insert(key, String::new());
    }
    for (key, ip) in &last_ip {
        if !ip.is_empty() && tab.cursor.contains_key(key) {
            tab.cursor.insert(key.clone(), ip.clone());
        }
    }
    *lock(&SERIAL) = Some(tab);
    // 仅文件不存在（全新安装）时生成一次；之后启动不重写。
    if raw.is_none() {
        write_routes_file(&path);
    }
}

/// IpSpec → 运行时节点：单 IP 节点，latency 跟节点走。
fn build_node(spec: route::IpSpec) -> Result<route::IpNode, String> {
    let ip = spec.ip.trim().to_string();
    let segs: Vec<&str> = ip.split('.').collect();
    let ok = segs.len() == 4
        && segs
            .iter()
            .all(|s| s.parse::<u32>().map(|v| v <= 255).unwrap_or(false));
    if !ok {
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
        sni: spec.sni.trim().to_string(),
        verify: spec.verify.trim().to_string(),
        hosts,
        latency: AtomicU64::new(spec.latency.unwrap_or(0)),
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
    route::install(nodes);
}

fn topup_from_seeds(doc: &mut TopoDoc, seeds: &TopoDoc, log: Option<&LogFn>) {
    let mut added = 0usize;
    for seed_node in &seeds.ips {
        if doc.ips.len() >= SERIAL_MAX_IPS {
            break;
        }
        let seed_ip = seed_node.ip.trim().to_string();
        // 按同地址找现有节点；找不到且 hosts 行存在则新建。
        let hit = doc
            .ips
            .iter_mut()
            .find(|n| n.ip.trim() == seed_ip);
        match hit {
            Some(n) => {
                // 同节点：补缺 IP 与缺边。
                for k in &seed_node.hosts {
                    if !n.hosts.iter().any(|x| x == k) {
                        n.hosts.push(k.clone());
                        added += 1;
                    }
                }
            }
            None => {
                if seed_node
                    .hosts
                    .iter()
                    .any(|k| route::is_route_key(k.trim()))
                {
                    doc.ips.push(seed_node.clone());
                    added += 1;
                }
            }
        }
    }
    if added > 0 {
        if let Some(l) = log {
            l(&format!("[串发] 路由种子补缺 {added} 处(新边缘 IP 上线)"));
        }
    }
}

/// 结果回写游标：成功驻留/失败前移/零写盘；内容域不记游标但清死亡退避与 421/超时短冷却。
pub fn cursor_note(host: &str, ip: &str, ok: bool) {
    let Some(row) = route::route_for(host) else {
        return;
    };
    let key = row.key.clone();
    let track = !row.flags.content;
    let Some(circle) = route::dial_targets(host) else {
        return;
    };
    if circle.is_empty() {
        return;
    }
    let mut g = lock(&SERIAL);
    let Some(t) = g.as_mut() else { return };
    if ok {
        t.dead.remove(ip);
        if track {
            t.cursor.insert(key, ip.to_string());
        }
        edges::clear(ip, &row.key); // 成功只清短冷却(超时/421)；风控冷却不可清，只随时间过期
        return;
    }
    // 失败：前移到下一候选（整圈后复测）；内容域不挪游标。
    if track {
        if let Some(pos) = circle.iter().position(|p| p.ip == ip) {
            let next = &circle[(pos + 1) % circle.len()];
            t.cursor.insert(key, next.ip.clone());
        }
    }
}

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

/// 拨号认领集：同一 IP 全进程至多一条腿（跨 host 去重），窗口起拨到入库/失败；TCP 隧道腿不认领。
static DIAL_CLAIMS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// 认领拨号：false = 该 IP 已有腿在拨，本腿不出场。
pub(crate) fn claim_dial(ip: &str) -> bool {
    lock(&DIAL_CLAIMS).insert(ip.to_string())
}

/// 释放认领：入库/失败后必调。
pub(crate) fn release_dial(ip: &str) {
    lock(&DIAL_CLAIMS).remove(ip);
}

/// 串发请求描述：拨哪个 host、怎么拨。
pub struct DialSkip<'a> {
    pub host: &'a str,
    pub tls_handshake: bool,
    pub skip_ips: &'a [String],
}

/// 证书校验失败按小写子串认，仅认校验不过，不认系统根证书缺失。
fn cert_miss(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    [
        "certificate_verify",
        "certificate verify",
        "verify failed",
        "hostname mismatch",
    ]
    .iter()
    .any(|k| m.contains(*k))
}

/// 锚点选错提示：同一 (IP, 锚点) 只打一次；空锚点 = 默认证书未覆盖该域名。
fn log_cert_miss(ip: &str, sni: &str, verify: &str, host: &str, log: Option<&LogFn>) {
    let Some(log) = log else { return };
    static SEEN: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
    {
        let mut seen = lock(&SEEN);
        let key = format!("{ip}|{verify}");
        if seen.contains(&key) {
            return;
        }
        if seen.len() >= 512 {
            seen.clear();
        }
        seen.insert(key);
    }
    // 空锚点在 route::dial_targets 里已被换成了目标域名，所以"等于 host"就是"这行没填 verify"。
    let blank = verify.is_empty() || verify.eq_ignore_ascii_case(host);
    let what = if blank {
        format!("默认证书没覆盖 {host}(verify 留空 = 拿目标域名当锚点)")
    } else {
        format!("锚点 {verify} 没印在这张证书上")
    };
    log(&format!("[串发] {ip} 证书校验失败: {what}, SNI={sni}"));
    log(&format!(
        "[串发]   这行 verify 填证书 SAN 里任意一个域名即可(不必等于目标域名)。查法: openssl s_client -connect {ip}:443 -servername {sni} </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName"
    ));
}

/// IP 级死亡退避（全局共享）：TCP/h2 失败即退避，60/300/1800s 递增、自动过期。
pub fn note_dead(ip: &str) {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        let n = t.dead.get(ip).map(|(_, n)| *n).unwrap_or(0) + 1;
        let secs = match n {
            1 => 60,
            2 => 300,
            _ => 1800,
        };
        t.dead.insert(ip.to_string(), (Instant::now() + Duration::from_secs(secs), n));
    }
}

/// 清除死亡退避：IP 建连成功即清除。
pub(crate) fn clear_dead(ip: &str) {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        t.dead.remove(ip);
    }
}

/// IP 测速后清空内存游标（SERIAL.cursor 为权威，settings.json 为副本）。
pub fn clear_cursors() {
    let mut g = lock(&SERIAL);
    if let Some(t) = g.as_mut() {
        t.cursor.clear();
    }
}

/// 是否在死亡冷却：查 IP 或节点（ip|sni），竞速与外部预检共用此口径。
pub fn dial_cooling(ip: &str, sni: &str) -> bool {
    let g = lock(&SERIAL);
    let Some(t) = g.as_ref() else { return false };
    let now = Instant::now();
    let cooling = |k: &str| t.dead.get(k).is_some_and(|(until, _)| now < *until);
    cooling(ip) || cooling(&format!("{ip}|{sni}"))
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
) -> Result<(dial::Dialed, String, String), String> {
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
    let track = !row.flags.content;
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
    // 慢 IP 软排除：全慢时 usable 原样返回；会话域固定单 IP 不参与。
    let mut slow_skipped = 0usize;
    if crate::server::upstream::host_class(host) != crate::server::upstream::HostClass::Session {
        let ips: Vec<String> = circle.iter().map(|p| p.ip.clone()).collect();
        let keep = speed::usable(&ips);
        if keep.len() < ips.len() {
            slow_skipped = ips.len() - keep.len();
            circle.retain(|p| keep.iter().any(|k| k == &p.ip));
        }
    }
    if circle.is_empty() {
        return Err(format!("路由 [{key}] 没有可用候选 IP({host})"));
    }
    // 尝试顺序：游标 IP 优先，其余按建连延迟升序、未测垫底。
    let start_ip = {
        let g = lock(&SERIAL);
        g.as_ref().unwrap().cursor.get(&key).cloned()
    };
    let order = dial_order(&circle, start_ip.as_deref());

    let mut last_err: Option<String> = None;
    let mut tried = 0usize;
    let mut dead_skipped = 0usize;
    let mut claimed_skipped = 0usize;
    for (oi, &ci) in order.iter().enumerate() {
        let p = &circle[ci];
        // 死亡退避双键：TCP/h2 失败记 IP 粒度；TLS 握手超时记 ip|sni 粒度。
        if dial_cooling(&p.ip, &p.sni) {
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
        let result = dial::dial_one(&p.ip, &p.sni, &p.verify, tls_handshake).await;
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
                    "[串发] {host} 试 {}({}) {verdict} {}ms [{tried}/{}]",
                    p.ip,
                    p.sni,
                    dt.as_millis(),
                    order.len()
                ));
            }
        }
        match result {
            Ok(conn) => {
                // 成功驻留；落盘 settings.last_ip（无变化则 no-op）。
                if track {
                    let snap = {
                        let mut g = lock(&SERIAL);
                        let t = g.as_mut().unwrap();
                        t.cursor.insert(key.clone(), p.ip.clone());
                        t.cursor
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    };
                    crate::settings::set_last_ips(snap);
                }
                return Ok((conn, p.ip.clone(), p.sni.clone()));
            }
            Err(e) => {
                last_err = Some(e.to_string());
                // 前移到下一候选；物理顺序不动、零写盘（内容域不记）。
                if track {
                    let mut g = lock(&SERIAL);
                    let n = order.len();
                    let next = &circle[order[(oi + 1) % n]];
                    if let Some(t) = g.as_mut() {
                        t.cursor.insert(key.clone(), next.ip.clone());
                    }
                }
                // TCP 失败进死亡退避；TLS 失败只前移。
                let msg = e.to_string();
                // 证书校验失败：锚点未印在证书上，留提示日志。
                let cert_bad = msg.contains("TLS") && cert_miss(&msg);
                if cert_bad {
                    log_cert_miss(&p.ip, &p.sni, &p.verify, host, log);
                }
                let tcp_level = msg.starts_with("TCP")
                    || matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    );
                if tcp_level {
                    note_dead(&p.ip);
                }
                // TLS 握手超时 = 节点级死亡退避。
                let timed_out = e.kind() == std::io::ErrorKind::TimedOut
                    || msg.contains("超时")
                    || msg.to_lowercase().contains("timed out");
                if tls_handshake && !tcp_level && !cert_bad && timed_out {
                    // 节点级死亡退避（键 = ip|sni）：握手超时。
                    note_dead(&format!("{}|{}", p.ip, p.sni));
                }
                continue;
            }
        }
    }

    if tried == 0 {
        // 一条腿都没轮到拨 = 候选全被认领：哨兵让调用方稍候重查池。
        if claimed_skipped > 0 {
            return Err(crate::server::upstream::ERR_ALL_CLAIMED.to_string());
        }
        return Err(format!(
            "[{key}] {host} 无可拨候选: 共 {total_candidates} 个, {occupied_n} 个已有通道被跳过, \
             {dead_skipped} 个死亡冷却, {slow_skipped} 个慢冷却"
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

/* ---------- 通道池统一入口 ---------- */

/// per-host 建造锁：未命中只放一个进拨号，等锁者重查池骑现成的。
static BUILD_LOCKS: std::sync::OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    std::sync::OnceLock::new();

/// 建造等待上界 15s（盖过 RACE_WINDOW 8s + h2 握手 5s + 余量），建造本身也受此限。
pub(crate) const BUILD_WAIT_SECS: u64 = 15;

/// 测试专用：读游标驻留（内存态、零写盘）。
#[cfg(test)]
pub(crate) fn cursor_of(route_key: &str) -> Option<String> {
    lock(&SERIAL).as_ref()?.cursor.get(route_key).cloned()
}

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
) -> Result<(crate::server::upstream::H2Upstream, bool), String> {
    use crate::server::upstream as chan;
    let Some(targets) = route::dial_targets(host) else {
        return Err(format!("域名不在路由表({host})"));
    };
    if targets.is_empty() {
        return Err(format!("{host} 候选 IP 全部在边冷却中"));
    }
    let ips: Vec<String> = targets.iter().map(|t| t.ip.clone()).collect();
    let session = chan::host_class(host) == chan::HostClass::Session;
    // 慢 IP 软排除：全慢时 usable 原样返回；会话域固定单 IP 不参与。
    let ips = if session { ips } else { speed::usable(&ips) };

    // 1) 选：会话域只认自己建的通道；内容域/其他谁闲用谁。
    if let Some(up) = pick_channel(host, &ips, session) {
        let saturated =
            up.inflight.load(std::sync::atomic::Ordering::Relaxed) >= up.max_streams.max(1);
        if !saturated || session {
            return Ok((up, false));
        }
        // 2) 溢出：全满则补临时通道，补不出骑现有连接排队。
        return match overflow_build(host, &targets, log).await {
            Some(new) => Ok((new, true)),
            None => Ok((up, false)),
        };
    }

    // 池空排队等在途建造：锁队列即建造登记簿，唤醒后双检、前一位失败则顶上；每人 15s 上界。
    let gate = build_lock(host);
    let deadline = Instant::now() + Duration::from_secs(BUILD_WAIT_SECS);
    loop {
        if let Some(up) = pick_channel(host, &ips, session) {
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
        if let Some(up) = pick_channel(host, &ips, session) {
            return Ok((up, false));
        }
        // 建造（内容域竞速/其余串发）也受同一硬窗；串发超窗只影响本请求。
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return Err(format!("{host} 建造在途等待超时({BUILD_WAIT_SECS}s), 走兜底"));
        }
        match tokio::time::timeout(remain, chan::dial_upstream(host, log)).await {
            Ok(Err(e)) if e == chan::ERR_ALL_CLAIMED => {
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

/* ---------- 黑洞触发链：池子摘出 → 通知建连机器人换血 ---------- */

/// 黑洞按域处置：会话域摘黑+游标前移+预建；内容域软禁黑 IP 60s+换血补缺；其他域暂缓。
pub fn on_channel_blackhole(host: &str, ip: &str, log: &LogFn) {
    use crate::server::upstream as chan;
    match chan::host_class(host) {
        chan::HostClass::Session => {
            chan::cull_channel(ip);
            cursor_note(host, ip, false); // 游标挪到下一候选，别死磕黑 IP
            route::sink_latency(ip); // 拨号排序同步降权，不然游标挪了排序还把它排第一
            (log)(&format!(
                "[黑洞] {host} 会话通道 {ip} 弃用, 游标挪动并预建替代通道"
            ));
            let host = host.to_string();
            let log = log.clone();
            tokio::spawn(async move {
                // 预建：池空即拨，游标已指向下一候选 IP
                let _ = get_or_build(&host, &log).await;
            });
        }
        chan::HostClass::Content => {
            // 软禁 60s 不杀在途（cull 会连坐全部在途流）。
            speed::bench(ip);
            (log)(&format!(
                "[黑洞] {host} {ip} 暂缓(数据窗零字节), 触发全量换血"
            ));
            if speed::try_begin_rebuild(host) {
                ensure_coverage(host, log.clone());
            }
        }
        _ => {
            speed::bench(ip);
        }
    }
}

/// 建连机器人：把 host 缺通道的 IP 都建出来（一 IP 一条），直接入池，去留交给真实流量。
fn ensure_coverage(host: &str, log: LogFn) {
    let host = host.to_string();
    tokio::spawn(async move {
        use crate::server::upstream as chan;
        let targets = route::dial_targets(&host).unwrap_or_default();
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

/// 竞速候选准备：滤死亡冷却→滤暂缓（全滤空回退全表）；调用方须非会话域。
pub(crate) fn dial_candidates(host: &str) -> Vec<route::NodeIp> {
    let targets = route::dial_targets(host).unwrap_or_default();
    let alive: Vec<route::NodeIp> = targets
        .iter()
        .filter(|t| !dial_cooling(&t.ip, &t.sni))
        .cloned()
        .collect();
    let alive = if alive.is_empty() { targets } else { alive };
    let ips: Vec<String> = alive.iter().map(|t| t.ip.clone()).collect();
    let keep = speed::usable(&ips);
    alive
        .into_iter()
        .filter(|t| keep.iter().any(|ip| ip == &t.ip))
        .collect()
}

/// 内容域 TCP 竞速（仅 MITM 关隧道用）：并发拨 TCP，首个通的开管；不认领、不错峰、不建池；会话域不进。
pub async fn tcp_race_connect(host: &str) -> Result<(dial::Dialed, String), String> {
    if SERIAL_COOL.open(host) {
        return Err("串发冷却中(全灭后 30s 内), 走兜底".to_string());
    }
    let cands = dial_candidates(host);
    if cands.is_empty() {
        return Err(format!("{host} 候选 IP 全部在边冷却中, 走兜底"));
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<(dial::Dialed, String), String>>(cands.len());
    for node in cands {
        let tx2 = tx.clone();
        tokio::spawn(async move {
            match dial::dial_one(&node.ip, &node.sni, &node.verify, false).await {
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
fn msg_is_tcp_dead(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionRefused
        || e.kind() == std::io::ErrorKind::ConnectionReset
        || e.kind() == std::io::ErrorKind::ConnectionAborted
        || e.to_string().starts_with("TCP")
}

/// 池内挑一条：会话域只认自建通道，内容域/其他任意。
fn pick_channel(
    host: &str,
    ips: &[String],
    session: bool,
) -> Option<crate::server::upstream::H2Upstream> {
    if session {
        crate::server::upstream::cached_h2_own(host, ips)
    } else {
        crate::server::upstream::cached_h2_in(ips)
    }
}

/// 溢出只补零通道 IP 的临时通道；满载骑排队；溢出句柄不外发、闲置即焚；会话域不溢出。
async fn overflow_build(
    host: &str,
    targets: &[route::NodeIp],
    log: &LogFn,
) -> Option<crate::server::upstream::H2Upstream> {
    use crate::server::upstream as chan;
    if chan::host_class(host) == chan::HostClass::Session {
        return None;
    }
    // 首选且唯一：零通道 IP。
    let Some(node) = targets
        .iter()
        .filter(|t| chan::conn_count_on_ip(&t.ip) == 0 && !dial_cooling(&t.ip, &t.sni))
        .next()
        .cloned()
    else {
        return None;
    };
    let gate = build_lock(host);
    let Ok(_guard) = gate.try_lock() else {
        return None; // 建造/溢出在途：不排队，用现有通道凑合
    };
    let conn = dial::dial_one(&node.ip, &node.sni, &node.verify, true).await.ok()?;
    match chan::h2_from_dialed(host, conn, &node.ip, log).await {
        Ok(mut up) => {
            up.overflow = true;
            (log)(&format!("[溢出] {host} 零通道 IP 补建: {}", node.ip));
            Some(chan::store_h2(&node.ip, up))
        }
        Err(_) => {
            // h2 谈不成 = IP 建不成通道，进死亡退避。
            note_dead(&node.ip);
            None
        }
    }
}

/// 失败上报：摘通道+记账；新拨游标前移+罚边冷却，骑来的旧通道只摘不罚。
pub fn report_failure(up: &crate::server::upstream::H2Upstream, host: &str, fresh: bool) {
    use crate::server::upstream as chan;
    chan::drop_h2_id(&up.ip, up.id);
    if !fresh {
        return;
    }
    // 先挪游标再拉黑。
    cursor_note(host, &up.ip, false);
    if let Some(row) = route::route_for(host) {
        edges::mark_stall(&up.ip, &row.key);
    }
}

// 下载门镜像链已整体挪到 download/crew.rs：镜像与串发表（IP 通道退避/游标）
// 无关，crew::mirror_chain 直接查 settings.json 注册表，不走内存中转。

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
    pub fn clear(&self, host: &str) {
        self.lock().remove(host);
    }
}

#[cfg(test)]
#[path = "../tests/pool/dial_crew_tests.rs"]
mod dial_crew_tests;

#[cfg(test)]
#[path = "../tests/pool/mod.rs"]
mod tests;
