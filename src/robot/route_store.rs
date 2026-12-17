//! 路由表装载与落盘：读 routes.json、容错解析、坏表兜底、节点构造、表外域名候选记忆。
//! 归属机器人：路由表是拨号拓扑，实测延迟由这里读写。

use crate::util::{lock, LogFn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::robot::route;

/// 路由表文件名：ips 节点实测数据，手改入口。
const ROUTES_FILE: &str = "routes.json";

/// 测试离线夹具种子（不联网、可重复）；生产无内置种子，routes.json 随发布包提供。
#[cfg(test)]
const TEST_SEED: &str = include_str!("../tests/fixtures/routes_seed.json");

/// 测试专用：用离线夹具装基线表。
#[cfg(test)]
pub(crate) fn seed_db() -> TopoDoc {
    parse_routes_tolerant(TEST_SEED, None)
        .map(|(d, _)| d)
        .unwrap_or_default()
}

/// 坏表兜底：生产无内置种子 → 空表启动不写盘；测试读离线夹具重建（可重复）。
#[cfg(not(test))]
fn recover_broken(log: Option<&LogFn>) -> (TopoDoc, bool) {
    if let Some(l) = log {
        l("[串发] 无内置种子, 空表启动, 磁盘文件不动");
    }
    (TopoDoc::default(), false)
}

#[cfg(test)]
fn recover_broken(log: Option<&LogFn>) -> (TopoDoc, bool) {
    let doc = parse_routes_tolerant(TEST_SEED, log)
        .map(|(d, _)| d)
        .unwrap_or_default();
    let seeded = !doc.ips.is_empty();
    (doc, seeded)
}

static SERIAL_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static SERIAL_LOG: Mutex<Option<LogFn>> = Mutex::new(None);

/// 总机分诊表一行：去向键（intercept/download/cache/shard）+ 网址模式清单。
/// 表的真源在 routes.json，人手可改；settings.json 不再持有此表。
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
#[serde(default)]
pub(crate) struct IntentRow {
    pub(crate) intent: String,
    pub(crate) patterns: Vec<String>,
}

/// 路由表文档：ips 实测数据 + content 名单 + intentTable 分诊表 + memo 运行记忆（路由行由节点 hosts 并集自动派生）。
#[derive(Default)]
pub(crate) struct TopoDoc {
    pub(crate) ips: Vec<route::IpSpec>,
    pub(crate) content: Vec<String>,
    /// 总机分诊表：四键去向各自的网址模式清单，随 routes.json 分发、人手可改。
    pub(crate) intent_table: Vec<IntentRow>,
    /// 运行记忆：表外域名 → 候选 IP（DoH 解析结果落盘，拨号直用）。
    pub(crate) memo: Vec<(String, Vec<String>)>,
}

/// 容错解析：坏段只丢该段；salvaged = 有段被丢弃，调用方备份原文件。
pub(crate) fn parse_routes_tolerant(raw: &str, log: Option<&LogFn>) -> Option<(TopoDoc, bool)> {
    let root: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = root.as_object()?;
    let mut doc = TopoDoc::default();
    let mut salvaged = false;
    let say = |msg: String| {
        if let Some(l) = log {
            l(&msg);
        }
    };

    if let Some(ips) = obj.get("ips") {
        match serde_json::from_value::<Vec<route::IpSpec>>(ips.clone()) {
            Ok(v) => doc.ips = v,
            Err(e) => {
                salvaged = true;
                say(format!("[串发] routes.json ips 段写坏({e}), 该段丢弃"));
            }
        }
    }

    // routes：只认 content 名单；其余段全停读（路由行由 ips 段 hosts 自动派生）。
    if let Some(serde_json::Value::Object(map)) = obj.get("routes") {
        for (key, value) in map {
            if key == "content" {
                if let serde_json::Value::Array(hosts) = value {
                    for h in hosts {
                        match h.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(host) => {
                                if doc.content.iter().any(|c| c == host) {
                                    salvaged = true;
                                    say(format!("[串发] routes[content] 重复域名 {host}, 该行丢弃"));
                                    continue;
                                }
                                doc.content.push(host.to_string());
                            }
                            None => {
                                salvaged = true;
                                say("[串发] routes[content] 有空域名, 该行丢弃".into());
                            }
                        }
                    }
                } else {
                    salvaged = true;
                    say("[串发] routes[content] 格式不对, 该段丢弃".into());
                }
            } else {
                say(format!("[串发] routes.json routes[{key}] 段已停读(行由 ips 段自动派生)"));
            }
        }
    }

    // intentTable：总机分诊表，人手可改。对象形式：键=去向四键之一，值=网址模式数组。
    // 坏行丢弃但不标 salvaged——绝不为清理手改表而写盘；整段坏/缺由 serial_load 用代码默认表兜底。
    if let Some(value) = obj.get("intentTable") {
        if let Some(map) = value.as_object() {
            // 先收合法行，再按固定四键顺序输出：serde_json::Map 无序，
            // 直接遍历会让表顺序（及写回顺序）随字母序漂移，影响分诊优先级。
            let mut found: Vec<(String, Vec<String>)> = Vec::new();
            for (intent, pats) in map {
                let intent = intent.trim();
                let patterns: Vec<String> = match pats.as_array() {
                    Some(a) => a
                        .iter()
                        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                        .map(str::to_string)
                        .collect(),
                    None => Vec::new(),
                };
                if !matches!(intent, "intercept" | "download" | "cache" | "shard")
                    || patterns.is_empty()
                {
                    say("[串发] routes[intentTable] 非法行丢弃".into());
                    continue;
                }
                found.push((intent.to_string(), patterns));
            }
            for intent in ["intercept", "download", "cache", "shard"] {
                if let Some((_, patterns)) = found.iter().find(|(k, _)| k == intent) {
                    doc.intent_table.push(IntentRow {
                        intent: intent.to_string(),
                        patterns: patterns.clone(),
                    });
                }
            }
        } else {
            say("[串发] routes[intentTable] 段写坏(应为对象), 回默认表".into());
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
                say(format!("[串发] memo[{host}] 格式不对, 该行丢弃"));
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

    // mirrors* 段全停读：镜像唯一真源是 settings.workerMirrors 注册表。
    for k in obj.keys() {
        if k.starts_with("mirrors") {
            say(format!("[串发] routes.json {k} 段已停读(旧格式), 镜像按注册表重建"));
        }
    }
    Some((doc, salvaged))
}

/// 落盘：ips 实测数据 + content 名单（路由行由节点 hosts 自动派生，不落盘）。
pub(crate) fn encode_routes() -> String {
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

    // intentTable 总机分诊表：对象形式，键=去向、值=模式数组；从内存当前表写回。
    // 空表不写键（缺键=回默认表）。
    let intents = crate::intent::rows_snapshot();
    if !intents.is_empty() {
        let rows: Vec<String> = intents
            .iter()
            .map(|r| {
                let pats: Vec<String> = r.patterns.iter().map(json_of).collect();
                format!("    {}: [{}]", json_of(&r.intent), pats.join(", "))
            })
            .collect();
        parts.push(format!("  \"intentTable\": {{\n{}\n  }}", rows.join(",\n")));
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

/// memo 内存态：加载时从 routes.json memo 段播种。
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

/// memo 全部 host（测速排序用，快照）。
pub(crate) fn memo_hosts() -> Vec<String> {
    memo_lock().keys().cloned().collect()
}

/// 写入/更新一个 host 的候选（变化才写盘）。
pub(crate) fn memo_put(host: &str, ips: Vec<String>) {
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
pub(crate) fn memo_evict(host: &str, ip: &str) {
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
    // 健康 = ips 非空即可：content 名单缺失也能装表，不因此重建抹掉手调节点。
    let healthy = parsed.as_ref().is_some_and(|(d, salvaged)| !*salvaged && !d.ips.is_empty());

    // memo 与表健康无关：先取出（无论表坏不坏，解析出的记忆照单全收）。
    let parsed_memo = parsed.as_ref().map(|(d, _)| d.memo.clone()).unwrap_or_default();
    let mut seeded = false;
    let mut doc = if healthy {
        parsed.expect("healthy 已确认有解析结果").0
    } else {
        let why = match (&raw, &parsed) {
            (None, _) => "文件读不到",
            (Some(_), None) => "解析失败",
            (Some(_), Some((_, true))) => "有段写坏",
            (Some(_), Some(_)) => "无 ips 节点",
        };
        if let Some(l) = log.as_ref() {
            l(&format!("[串发] routes.json {why}"));
        }
        if raw.is_some() && std::fs::copy(&path, path.with_extension("json.bak")).is_ok() {
            if let Some(l) = log.as_ref() {
                l("[串发] 原文件已备份为 routes.json.bak");
            }
        }
        let (seeds, ok) = recover_broken(log.as_ref());
        seeded = ok;
        seeds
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
    let need_write = seeded || dropped > 0;
    route::install(nodes, doc.content);
    // 分诊表：磁盘读到就用，缺段/全坏回代码默认表；表在 intent 模块持有。
    let intent_rows = if doc.intent_table.is_empty() {
        crate::intent::default_rows()
    } else {
        doc.intent_table
    };
    crate::intent::install_rows(intent_rows);
    crate::robot::hands::serial_install(&last_ip);
    {
        let mut g = memo_lock();
        for (host, ips) in doc.memo {
            g.insert(host, ips);
        }
    }
    // 只有读不到/内容坏才写盘；健康启动一个字节都不动。
    if need_write {
        write_routes_file(&path);
    }
}

/// IpSpec → 运行时节点：单 IP 节点，latency 跟节点走。
pub(crate) fn build_node(spec: route::IpSpec) -> Result<route::IpNode, String> {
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
        ip,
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
    let intent_rows = if seeds.intent_table.is_empty() {
        crate::intent::default_rows()
    } else {
        seeds.intent_table
    };
    crate::intent::install_rows(intent_rows);
}
