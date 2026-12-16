//! 路由表装载与落盘：读 routes.json、容错解析、种子重建、节点构造、表外域名候选记忆。
//! 归属机器人：路由表是拨号拓扑，种子与实测延迟都由这里读写。

use crate::util::{lock, LogFn};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::robot::route;

/// 路由表文件名：ips 节点实测数据，手改入口。
const ROUTES_FILE: &str = "routes.json";

/// 本次启动是否由远程种子重建（磁盘表读不到/坏损且拉取成功）。
/// serial_load 发生在 tokio runtime 之前，用标志传给启动后触发 IP 测速。
pub static REMOTE_SEED_REBUILT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// 远程种子源：磁盘 routes.json 读不到/坏损时才拉，平时零联网。
#[cfg(not(test))]
const SEED_URL: &str = "https://save.187920.xyz/json/routes.json";

/// 同步拉取远程种子（WinINET 直连；发生在 tokio runtime 建立之前，不能 async）。
/// 返回原始 JSON 文本；失败一律 None，由调用方决定降级。
#[cfg(not(test))]
fn fetch_remote_seed(log: Option<&LogFn>) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinInet::{
        InternetCloseHandle, InternetOpenUrlW, InternetOpenW, InternetReadFile, InternetSetOptionW,
        INTERNET_FLAG_NO_CACHE_WRITE, INTERNET_FLAG_RELOAD, INTERNET_OPTION_CONNECT_TIMEOUT,
        INTERNET_OPTION_RECEIVE_TIMEOUT, INTERNET_OPEN_TYPE_DIRECT,
    };

    let url: Vec<u16> = SEED_URL.encode_utf16().chain(std::iter::once(0)).collect();
    let agent: Vec<u16> = "gitport-seed\0".encode_utf16().collect();
    unsafe {
        // DIRECT：不读系统 PAC（上一轮可能把 PAC 指向本代理），避免自循环。
        let root = InternetOpenW(
            PCWSTR(agent.as_ptr()),
            INTERNET_OPEN_TYPE_DIRECT.0,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if root.is_null() {
            return None;
        }
        let timeout = 8000u32;
        let _ = InternetSetOptionW(
            Some(root as *const _),
            INTERNET_OPTION_CONNECT_TIMEOUT,
            Some(&timeout as *const _ as *const std::ffi::c_void),
            4,
        );
        let _ = InternetSetOptionW(
            Some(root as *const _),
            INTERNET_OPTION_RECEIVE_TIMEOUT,
            Some(&timeout as *const _ as *const std::ffi::c_void),
            4,
        );
        let handle = InternetOpenUrlW(
            root,
            PCWSTR(url.as_ptr()),
            None,
            INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE,
            None,
        );
        if handle.is_null() {
            let _ = InternetCloseHandle(root);
            return None;
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let mut got = 0u32;
        loop {
            if InternetReadFile(
                handle,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut got,
            )
            .is_err()
            {
                break;
            }
            if got == 0 {
                break;
            }
            out.extend_from_slice(&buf[..got as usize]);
            if out.len() > 2 * 1024 * 1024 {
                break; // 异常超大响应止步，不当种子
            }
        }
        let _ = InternetCloseHandle(handle);
        let _ = InternetCloseHandle(root);
        match String::from_utf8(out) {
            Ok(s) if !s.trim().is_empty() => Some(s),
            _ => {
                if let Some(l) = log {
                    l("[串发] 远程种子响应为空或非 UTF-8");
                }
                None
            }
        }
    }
}

/// 种子来源：生产拉远程，测试读离线夹具（不联网、可重复）。
#[cfg(not(test))]
fn rebuild_seed(log: Option<&LogFn>) -> TopoDoc {
    let Some(raw) = fetch_remote_seed(log) else {
        return TopoDoc::default();
    };
    parse_routes_tolerant(&raw, log)
        .map(|(d, _)| d)
        .unwrap_or_default()
}

#[cfg(test)]
const TEST_SEED: &str = include_str!("../tests/fixtures/routes_seed.json");

#[cfg(test)]
fn rebuild_seed(_log: Option<&LogFn>) -> TopoDoc {
    parse_routes_tolerant(TEST_SEED, None)
        .map(|(d, _)| d)
        .unwrap_or_default()
}

/// 测试专用：用离线夹具种子装基线表。
#[cfg(test)]
pub(crate) fn seed_db() -> TopoDoc {
    rebuild_seed(None)
}

static SERIAL_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static SERIAL_LOG: Mutex<Option<LogFn>> = Mutex::new(None);

/// 路由表文档：ips 实测数据 + content 名单 + memo 运行记忆（路由行由节点 hosts 并集自动派生）。
#[derive(Default)]
pub(crate) struct TopoDoc {
    pub(crate) ips: Vec<route::IpSpec>,
    pub(crate) content: Vec<String>,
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
    // 远程种子拉取失败时只装空表，不写盘——绝不把磁盘上未损坏的旧表抹成空表。
    let mut seed_failed = false;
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
            l(&format!("[串发] routes.json {why}, 拉远程种子重建并写盘"));
        }
        if raw.is_some() && std::fs::copy(&path, path.with_extension("json.bak")).is_ok() {
            if let Some(l) = log.as_ref() {
                l("[串发] 原文件已备份为 routes.json.bak");
            }
        }
        let seeds = rebuild_seed(log.as_ref());
        if seeds.ips.is_empty() {
            // 拉不到远程种子：保留空表不写盘，别把磁盘上的旧表抹成空的。
            seed_failed = true;
            if let Some(l) = log.as_ref() {
                l("[串发] 远程种子拉取失败, 本次以空表启动, 磁盘文件不动");
            }
            TopoDoc::default()
        } else {
            // 远程种子重建成功：标记本次启动需要跑一次 IP 测速（runtime 起来后触发）。
            REMOTE_SEED_REBUILT.store(true, std::sync::atomic::Ordering::SeqCst);
            TopoDoc {
                ips: seeds.ips,
                content: seeds.content,
                memo: Vec::new(),
            }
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
    let need_write = (!healthy || dropped > 0) && !seed_failed;
    route::install(nodes, doc.content);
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
}
