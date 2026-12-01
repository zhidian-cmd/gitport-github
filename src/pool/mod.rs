//! 连接池：ips×hosts 二部图为唯一权威；内容域竞速取最速，会话/低频域串发（游标驻留/失败前移），统一走 get_or_build。
pub mod dial;
pub mod edges;
pub mod probe;
pub mod route;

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

/// 路由表文档：ips 实测数据 + routes 路由键与分类（来自 seeds.json，编译进种子）。
#[derive(Default)]
struct TopoDoc {
    ips: Vec<route::IpSpec>,
    routes: Vec<route::RouteSpec>,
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

    // routes：三种格式兼容读 —— 新分组 {"session": [域名...]}、扁平
    // {"域名": "分类"}、旧数组 [{key, kind}]。坏行丢弃不整段报废。
    if let Some(routes) = obj.get("routes") {
        match routes {
            serde_json::Value::Object(map) => {
                let mut specs: Vec<route::RouteSpec> = Vec::with_capacity(map.len());
                let mut salvage = |msg: String| {
                    salvaged = true;
                    if let Some(l) = log {
                        l(&format!("[串发] routes.json {msg}, 该行丢弃"));
                    }
                };
                for (key, value) in map {
                    match value {
                        // 分组格式：键是分类名，值是域名数组。
                        serde_json::Value::Array(hosts) => {
                            let Some(kind) = kind_from_str(key) else {
                                salvage(format!("routes[{key}] 分类写坏"));
                                continue;
                            };
                            for h in hosts {
                                let Some(host) = h.as_str().map(str::trim).filter(|s| !s.is_empty())
                                else {
                                    salvage(format!("routes[{key}] 有空域名"));
                                    continue;
                                };
                                if specs.iter().any(|s| s.key == host) {
                                    salvage(format!("routes[{key}] 重复域名 {host}"));
                                    continue;
                                }
                                specs.push(route::RouteSpec {
                                    key: host.to_string(),
                                    kind,
                                });
                            }
                        }
                        // 扁平格式：键是域名，值是分类名。
                        v => match v.as_str().and_then(kind_from_str) {
                            Some(kind) => specs.push(route::RouteSpec {
                                key: key.clone(),
                                kind,
                            }),
                            None => salvage(format!("routes[{key}] 分类写坏")),
                        },
                    }
                }
                doc.routes = specs;
            }
            serde_json::Value::Array(_) => {
                // 旧格式 [{key, kind}, ...] 照读，不把现存手改表判成读不到。
                match serde_json::from_value::<Vec<route::RouteSpec>>(routes.clone()) {
                    Ok(v) => doc.routes = v,
                    Err(e) => {
                        salvaged = true;
                        if let Some(l) = log {
                            l(&format!("[串发] routes.json routes 段写坏({e}), 该段丢弃"));
                        }
                    }
                }
            }
            _ => {
                salvaged = true;
                if let Some(l) = log {
                    l("[串发] routes.json routes 段格式不对, 该段丢弃");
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

/// 落盘：ips 实测数据 + routes 路由键与分类（来自种子）。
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
                format!("\"hosts\": [{}]", hosts.join(", ")),
            ];
            let ms = n.latency.load(Ordering::Relaxed);
            if ms > 0 {
                fields.push(format!("\"latency\": {}", ms));
            }
            format!("    {{{}}}", fields.join(", "))
        })
        .collect();
    parts.push(format!("  \"ips\": [\n{}\n  ]", nodes.join(",\n")));

    // 路由键按分类分组：每个分类一行数组，手改即生效。
    let specs = route::routes_snapshot();
    let mut groups: Vec<String> = Vec::new();
    for (name, kind) in [
        ("session", route::Kind::Session),
        ("content", route::Kind::Content),
    ] {
        let keys: Vec<String> = specs
            .iter()
            .filter(|r| r.kind == kind)
            .map(|r| json_of(&r.key))
            .collect();
        if keys.is_empty() {
            continue;
        }
        groups.push(format!("    \"{}\": [{}]", name, keys.join(", ")));
    }
    parts.push(format!("  \"routes\": {{\n{}\n  }}", groups.join(",\n")));

    format!("{{\n{}\n}}\n", parts.join(",\n"))
}

fn json_of<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("JSON 序列化不会失败")
}

/// JSON 分类名 → Kind；写坏的分类按坏行处理，不猜默认值。
/// 旧盘 download 段兼容：并入 session（下载分诊已硬编码，表内不再有该分类）。
fn kind_from_str(s: &str) -> Option<route::Kind> {
    match s {
        "content" => Some(route::Kind::Content),
        "session" | "download" => Some(route::Kind::Session),
        _ => None,
    }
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

    // 启动唯一数据源 = 磁盘 routes.json：读得到就照单全收，不打种子补丁。
    let raw = std::fs::read_to_string(&path).ok();
    let parsed = raw
        .as_deref()
        .and_then(|b| parse_routes_tolerant(b, log.as_ref()));
    let healthy = parsed.as_ref().is_some_and(|(d, salvaged)| {
        !*salvaged
            && !d.ips.is_empty()
            && !d.routes.is_empty()
            && d.routes.iter().any(|r| !r.key.trim().is_empty())
    });

    let mut doc = if healthy {
        parsed.expect("healthy 已确认有解析结果").0
    } else {
        // 读不到（文件缺失/IO 失败/解析失败/段坏或缺）：备份原文件，按内置种子重建并写盘。
        let why = match (&raw, &parsed) {
            (None, _) => "文件读不到",
            (Some(_), None) => "解析失败",
            (Some(_), Some((_, true))) => "有段写坏",
            (Some(_), Some((d, false))) if d.ips.is_empty() => "无 ips 节点",
            (Some(_), Some(_)) => "无有效 routes 段",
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
            routes: seeds.routes,
        }
    };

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
    route::install(nodes, doc.routes);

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
    // 只有读不到/内容坏才写盘；健康启动一个字节都不动。
    if need_write {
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
    route::install(nodes, seeds.routes);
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

/// 证书校验失败提示：同一 IP 只打一次。verify 恒 = 目标 host（代码自动填）。
fn log_cert_miss(ip: &str, host: &str, log: Option<&LogFn>) {
    let Some(log) = log else { return };
    static SEEN: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
    {
        let mut seen = lock(&SEEN);
        if !seen.insert(ip.to_string()) {
            return;
        }
        if seen.len() >= 512 {
            seen.clear();
        }
    }
    log(&format!("[串发] {ip} 证书校验失败: 默认证书没覆盖 {host}"));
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

/// 是否在死亡冷却：IP 粒度，竞速与外部预检共用此口径。
pub fn dial_cooling(ip: &str) -> bool {
    let g = lock(&SERIAL);
    let Some(t) = g.as_ref() else { return false };
    let now = Instant::now();
    t.dead.get(ip).is_some_and(|(until, _)| now < *until)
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
) -> Result<(dial::Dialed, String), String> {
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
        let result = dial::dial_one(&p.ip, &p.verify, tls_handshake).await;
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
                return Ok((conn, p.ip.clone()));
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
                    log_cert_miss(&p.ip, host, log);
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
                    // 握手超时也记 IP 粒度死亡退避。
                    note_dead(&p.ip);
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

    // 池里有通道就复用（含满载，h2 会在服务端配额上排队）。
    if let Some(up) = pick_channel(&ips) {
        return Ok((up, false));
    }

    // 池空排队等在途建造：锁队列即建造登记簿，唤醒后双检、前一位失败则顶上；每人 15s 上界。
    let gate = build_lock(host);
    let deadline = Instant::now() + Duration::from_secs(BUILD_WAIT_SECS);
    loop {
        if let Some(up) = pick_channel(&ips) {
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
        if let Some(up) = pick_channel(&ips) {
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

/// 竞速候选准备：滤死亡冷却，表序输出。
pub(crate) fn dial_candidates(host: &str) -> Vec<route::NodeIp> {
    let targets = route::dial_targets(host).unwrap_or_default();
    let alive: Vec<route::NodeIp> = targets
        .iter()
        .filter(|t| !dial_cooling(&t.ip))
        .cloned()
        .collect();
    alive
}

/// h1.1 点名通道（下载门专用）：按会话游标串发拨 h1.1，一次只拨一条，无并发。
/// 机器人查表（会话域）→ 读游标 → 对游标 IP 拨 h1.1（无视该 IP 是否已有 h2
/// 通道）；成功驻留游标/失败前移，TCP 层死进死亡退避、TLS 失败不误杀（与串
/// 发同口径）。收满 want 条或窗到点即收（收多少算多少），名单走完也算完。
/// 返回拨好的连接（恒 Tls），调用方负责 h1 握手与包装。
pub async fn h1_channels(
    host: &str,
    want: usize,
    window: Duration,
    log: Option<&LogFn>,
) -> Vec<dial::Dialed> {
    let deadline = Instant::now() + window;
    let mut cands = dial_candidates(host);
    // 游标驻留 IP 置顶，其余保持表序。
    let start_ip = {
        let key = route::route_for(host).map(|r| r.key.clone());
        let g = lock(&SERIAL);
        key.and_then(|k| {
            g.as_ref()?
                .cursor
                .get(&k)
                .cloned()
                .filter(|s| !s.is_empty())
        })
    };
    if let Some(cur) = start_ip {
        if let Some(pos) = cands.iter().position(|t| t.ip == cur) {
            let c = cands.remove(pos);
            cands.insert(0, c);
        }
    }
    let mut out: Vec<dial::Dialed> = Vec::new();
    let mut tried = 0usize;
    for t in &cands {
        if out.len() >= want || Instant::now() >= deadline {
            break; // 收满或窗到点：收多少算多少
        }
        // 同 IP 全进程至多一条腿在拨：被占让位下一个。
        if !claim_dial(&t.ip) {
            continue;
        }
        tried += 1;
        let t0 = Instant::now();
        let r = dial::dial_one(&t.ip, &t.verify, true).await; // 全局闸门内 TCP+TLS
        release_dial(&t.ip);
        let dt = t0.elapsed().as_millis();
        match r {
            Ok(conn @ dial::Dialed::Tls(_)) => {
                cursor_note(host, &t.ip, true); // 成功驻留游标+清退避
                if let Some(log) = log {
                    log(&format!(
                        "[串发] {host} 试 {} 成功 {dt}ms [{tried}/{}]",
                        t.ip,
                        cands.len()
                    ));
                }
                out.push(conn);
            }
            Ok(dial::Dialed::Plain(_)) => unreachable!("tls_handshake=true 恒回 Tls"),
            Err(e) => {
                cursor_note(host, &t.ip, false); // 失败前移游标
                // TCP 层死（含握手超时）进死亡退避；TLS 拒谈不算死。
                let dead = matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                );
                if dead {
                    note_dead(&t.ip);
                }
                if let Some(log) = log {
                    log(&format!(
                        "[串发] {host} 试 {} 失败({e}) {dt}ms [{tried}/{}]",
                        t.ip,
                        cands.len()
                    ));
                }
            }
        }
    }
    if out.len() < want && tried > 0 {
        if let Some(log) = log {
            log(&format!(
                "[串发] {host} h1.1 点名窗到点/名单走完, 收 {} 条(要 {want})",
                out.len()
            ));
        }
    }
    out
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
            match dial::dial_one(&node.ip, &node.verify, false).await {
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

/// 池内挑一条：按占用率取最闲的，不分域名身份。
fn pick_channel(ips: &[String]) -> Option<crate::server::upstream::H2Upstream> {
    crate::server::upstream::cached_h2_in(ips)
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

// 下载门镜像链已整体挪到 download/mirror.rs：镜像与串发表（IP 通道退避/游标）
// 无关，mirror::mirror_chain 直接查 settings.json 注册表，不走内存中转。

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
    /// 测试专用清账（下载门熔断已删，正式代码不再用）。
    #[cfg(test)]
    pub fn clear(&self, host: &str) {
        self.lock().remove(host);
    }
}

#[cfg(test)]
#[path = "../tests/pool/dial_tests.rs"]
mod dial_tests;

#[cfg(test)]
#[path = "../tests/pool/mod.rs"]
mod tests;
