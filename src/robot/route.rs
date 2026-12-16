//! 路由表：ips 节点 × 路由键行，行由节点 hosts 并集派生；routes.json 只记 content 名单标注内容域。

use crate::util::lock;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// `ips` 块一条：IP + 支持的路由键。
#[derive(Debug, Clone, Deserialize, Default)]
pub struct IpSpec {
    #[serde(default)]
    pub ip: String,
    /// 本节点服务的路由键列表。
    #[serde(default)]
    pub hosts: Vec<String>,
    /// 拨号实测毫秒（0 = 未测）；写盘统一标量。
    #[serde(default)]
    pub latency: Option<u64>,
    /// ECH 钥匙铺域名：有值 = 本节点走双信封拨号，回写原样保留。
    #[serde(default)]
    pub ech: Option<String>,
}

/// 运行时节点：单个具体 IP。
#[derive(Debug)]
pub struct IpNode {
    /// 原始 ip 表达式，落盘回写用。
    pub raw: String,
    pub ip: String,
    /// 服务的路由键。
    pub hosts: Vec<String>,
    /// 拨号实测毫秒：事件回流更新（原子量）。
    pub latency: AtomicU64,
    /// ECH 钥匙铺域名：Some = 双信封拨号。
    pub ech: Option<String>,
}

impl Clone for IpNode {
    fn clone(&self) -> Self {
        Self {
            raw: self.raw.clone(),
            ip: self.ip.clone(),
            hosts: self.hosts.clone(),
            latency: AtomicU64::new(self.latency.load(Ordering::Relaxed)),
            ech: self.ech.clone(),
        }
    }
}

/// 拨号候选：一个具体 IP + 拨号实测毫秒。
#[derive(Clone, Debug)]
pub struct NodeIp {
    pub ip: String,
    /// 拨号实测毫秒（0 = 未测）：串发排序用。
    pub latency: u64,
    /// ECH 钥匙铺域名：Some = 机器人对此 IP 走双信封拨号。
    pub ech: Option<String>,
}

/// 把 `domain(ex,other)` 拆成 (裸键, 排除项)。无括号 = 排除为空。
/// 裸键保留 `*.` 前缀（做行键/索引键用）；排除项是相对裸键的子域标签，如 viewscreen。
/// 排除项支持前导 `*`（后缀匹配），如 `*-asset` 命中 `foo-asset`。
pub(crate) fn split_rule(raw: &str) -> (String, Vec<String>) {
    let raw = raw.trim().trim_end_matches('.');
    let (base, inside) = match raw.find('(') {
        Some(i) => (&raw[..i], Some(&raw[i + 1..])),
        None => (raw, None),
    };
    let base = base.trim().to_ascii_lowercase();
    let excludes = match inside {
        None => Vec::new(),
        Some(rest) => rest
            .trim()
            .trim_end_matches(')')
            .split(',')
            .map(|s| s.trim().trim_end_matches('.').trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
    };
    (base, excludes)
}

/// host 的紧邻裸键段是否命中排除列表（如 viewscreen.githubusercontent.com → viewscreen）。
fn excluded_by(excludes: &[String], host_lower: &str, bare: &str) -> bool {
    if excludes.is_empty() {
        return false;
    }
    let suffix = format!(".{bare}");
    let Some(prefix) = host_lower.strip_suffix(&suffix) else {
        return false;
    };
    let first = prefix.rsplit('.').next().unwrap_or("");
    if first.is_empty() {
        return false;
    }
    excludes.iter().any(|e| {
        if let Some(rest) = e.strip_prefix('*') {
            // 前导 *：后缀匹配（*-asset 命中 foo-asset）
            !rest.is_empty() && first.ends_with(rest)
        } else if let Some(rest) = e.strip_suffix('*') {
            // 尾随 *：前缀匹配（copilot-* 命中 copilot-proxy）
            !rest.is_empty() && first.starts_with(rest)
        } else {
            first == e
        }
    })
}

/// 用规则原文逐条判 host 是否命中（含括号排除）：供通道池按使用说明原文匹配。
/// 表内带括号说明的排除项在此真正生效；表外纯 host 走精确相等，照常命中。
pub(crate) fn rule_matches_host(raw: &str, host: &str) -> bool {
    let (key, excludes) = split_rule(raw);
    let Ok(row) = RouteRow::build(key, false, excludes) else {
        return false;
    };
    row.hits(&host.to_ascii_lowercase())
}

/// host 侧路由行；裸键含自身+子域，`*.` 仅子域，最长键胜。
pub struct RouteRow {
    /// 裸键（保留 `*.`，无括号）：与 host_index 键一致，落盘/展示用 raw_rule 原文。
    pub key: String,
    /// 内容域：竞速拨号、游标不记；由 routes.json content 名单标注。
    pub content: bool,
    /// 去掉 `*.` 的裸域名，全小写。
    bare: String,
    /// `*.` 前缀：只认子域，裸域不命中。
    sub_only: bool,
    /// 具体度 = bare 的字符数；多条同时命中时长的胜。
    rank: usize,
    /// 括号排除项：命中泛化键但落在这些子域标签上时，本行不命中。
    excludes: Vec<String>,
}

impl RouteRow {
    /// 测试构造：从 raw 解析裸键与排除项（生产路径统一走 derive_rows → build）。
    #[cfg(test)]
    pub fn new(raw: &str, content: bool) -> Result<Self, String> {
        let (key, excludes) = split_rule(raw);
        Self::build(key, content, excludes)
    }

    /// 内部构造：裸键 + 排除项已分离（derive_rows 合并后调用）。
    fn build(key: String, content: bool, excludes: Vec<String>) -> Result<Self, String> {
        let lower = key.to_ascii_lowercase();
        let (sub_only, bare) = match lower.strip_prefix("*.") {
            Some(rest) => (true, rest.to_string()),
            None => (false, lower),
        };
        if bare.is_empty() {
            return Err(format!("key {key:?} 缺域名"));
        }
        if bare.contains('*') {
            return Err(format!("key {key:?} 只允许开头一个 `*.`"));
        }
        if !bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(format!(
                "key {key:?} 含非法字符（域名只允许字母数字 . - _）"
            ));
        }
        if !bare.contains('.') || bare.starts_with('.') {
            return Err(format!("key {key:?} 不像域名（至少一个点）"));
        }
        Ok(Self {
            rank: bare.len(),
            key,
            content,
            bare,
            sub_only,
            excludes,
        })
    }

    /// host 命中要求点分隔边界（evilgithub.com 不命中 github.com），且不在括号排除里。
    #[inline]
    fn hits(&self, host_lower: &str) -> bool {
        let base_hit = if host_lower.len() > self.bare.len() && host_lower.ends_with(&self.bare) {
            host_lower.as_bytes()[host_lower.len() - self.bare.len() - 1] == b'.'
        } else {
            !self.sub_only && host_lower == self.bare
        };
        if !base_hit || host_lower == self.bare {
            return base_hit;
        }
        !excluded_by(&self.excludes, host_lower, &self.bare)
    }
}

/// content 规则：裸键 + 裸域 + 是否仅子域 + 排除项。
struct ContentRule {
    key: String,
    bare: String,
    sub_only: bool,
    excludes: Vec<String>,
}

/// 一行裸键是否落在某条 content 规则内（含通配覆盖子域，排除项除外）。
fn row_in_content(key: &str, rules: &[ContentRule]) -> bool {
    rules.iter().any(|r| {
        if key == r.key || key == r.bare {
            return true;
        }
        let hit = if key.len() > r.bare.len()
            && key.ends_with(&r.bare)
            && key.as_bytes()[key.len() - r.bare.len() - 1] == b'.'
        {
            true
        } else {
            !r.sub_only && key == r.bare
        };
        hit && !excluded_by(&r.excludes, key, &r.bare)
    })
}

/// 路由行派生：节点 hosts ∪ content 名单裸键，裸键相同处合并排除项；
/// content 标志按规则命中判定（通配覆盖子域、排除项除外），坏键跳过。
fn derive_rows(nodes: &[IpNode], content_keys: &[String]) -> Vec<RouteRow> {
    let rules: Vec<ContentRule> = content_keys
        .iter()
        .map(|raw| {
            let (key, excludes) = split_rule(raw);
            let lower = key.to_ascii_lowercase();
            let (sub_only, bare) = match lower.strip_prefix("*.") {
                Some(rest) => (true, rest.to_string()),
                None => (false, lower),
            };
            ContentRule { key, bare, sub_only, excludes }
        })
        .collect();

    struct Acc {
        key: String,
        excludes: Vec<String>,
    }
    let mut acc: Vec<Acc> = Vec::new();
    let mut add = |raw: &str| {
        let (key, excludes) = split_rule(raw);
        if let Some(a) = acc.iter_mut().find(|a| a.key == key) {
            for e in excludes {
                if !a.excludes.contains(&e) {
                    a.excludes.push(e);
                }
            }
        } else {
            acc.push(Acc { key, excludes });
        }
    };
    for n in nodes {
        for k in &n.hosts {
            add(k);
        }
    }
    for r in &rules {
        add(&r.key);
    }
    acc.into_iter()
        .filter_map(|a| {
            let content = row_in_content(&a.key, &rules);
            RouteRow::build(a.key, content, a.excludes).ok()
        })
        .collect()
}

/// 表 + 反向索引一体：Arc 持有，脱离锁安全读。
struct Topology {
    rows: Vec<RouteRow>,
    nodes: Vec<IpNode>,
    /// 路由键 → 节点下标。
    host_index: HashMap<String, Vec<usize>>,
    /// content 名单原文（含括号排除写法），落盘原样写回。
    content_raw: Vec<String>,
}

impl Topology {
    fn build(rows: Vec<RouteRow>, nodes: Vec<IpNode>, content_raw: Vec<String>) -> Self {
        let mut host_index: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, n) in nodes.iter().enumerate() {
            for k in &n.hosts {
                // 括号写法归一到裸键，和 RouteRow.key / dial_targets 对齐。
                host_index.entry(split_rule(k).0).or_default().push(i);
            }
        }
        Self {
            rows,
            nodes,
            host_index,
            content_raw,
        }
    }
}

static TABLE: Mutex<Option<Arc<Topology>>> = Mutex::new(None);

/// host → 命中下标；装载后不变，缓存无需失效。
static MEMO: Mutex<Option<HashMap<String, Option<usize>>>> = Mutex::new(None);

/// 装载路由表（启动一次；测试可反复调用），行由节点 hosts 并集 + content 名单派生。
pub fn install(nodes: Vec<IpNode>, content_keys: Vec<String>) {
    let content_raw = content_keys.clone();
    let topo = Arc::new(Topology::build(
        derive_rows(&nodes, &content_keys),
        nodes,
        content_raw,
    ));
    *lock(&TABLE) = Some(topo);
    *lock(&MEMO) = Some(HashMap::new());
}

/// 测试专用：装指定路由行（模拟未装载 = 空表，或钉分类行为）。
#[cfg(test)]
pub(crate) fn install_test(rows: Vec<RouteRow>, nodes: Vec<IpNode>) {
    let topo = Arc::new(Topology::build(rows, nodes, Vec::new()));
    *lock(&TABLE) = Some(topo);
    *lock(&MEMO) = Some(HashMap::new());
}

/// 命中的路由行。
pub struct Hit {
    topo: Arc<Topology>,
    idx: usize,
}

impl std::ops::Deref for Hit {
    type Target = RouteRow;
    fn deref(&self) -> &RouteRow {
        &self.topo.rows[self.idx]
    }
}

pub fn route_for(host: &str) -> Option<Hit> {
    let topo = lock(&TABLE).as_ref()?.clone();
    let mut memo = lock(&MEMO);
    let memo = memo.as_mut()?;
    let idx = match memo.get(host) {
        Some(v) => *v,
        None => {
            // 转小写；每个 host 只算一次，结果进 memo。
            let lower = host.to_ascii_lowercase();
            let mut best: Option<usize> = None;
            for (i, r) in topo.rows.iter().enumerate() {
                if !r.hits(&lower) {
                    continue;
                }
                // 同 rank 时更具体的声明胜（避免靠表内顺序）。
                let better = match best {
                    None => true,
                    Some(b) => {
                        let cur = &topo.rows[b];
                        r.rank > cur.rank || (r.rank == cur.rank && r.sub_only && !cur.sub_only)
                    }
                };
                if better {
                    best = Some(i);
                }
            }
            if memo.len() < 4096 {
                memo.insert(host.to_string(), best);
            }
            best
        }
    }?;
    Some(Hit { topo, idx })
}

/// 查询管线：host → 邻接节点展开 IP → 去重；None = 不在表，Some(空) = 表坏。
pub fn dial_targets(host: &str) -> Option<Vec<NodeIp>> {
    let topo = lock(&TABLE).as_ref()?.clone();
    let row_idx = route_for(host)?.idx;
    let key = &topo.rows[row_idx].key;
    let mut out: Vec<NodeIp> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for &ni in topo.host_index.get(key).into_iter().flatten() {
        let node = &topo.nodes[ni];
        let ip = &node.ip;
        if !seen.insert(ip.as_str()) {
            continue;
        }
        out.push(NodeIp {
            ip: ip.clone(),
            latency: node.latency.load(Ordering::Relaxed),
            ech: node.ech.clone(),
        });
    }
    Some(out)
}

/// 按 IP 反查节点声明的全部路由键（通道使用说明）；不在表内返回 None。
pub fn hosts_of_ip(ip: &str) -> Option<Vec<String>> {
    let topo = lock(&TABLE).as_ref()?.clone();
    let node = topo.nodes.iter().find(|n| n.ip == ip)?;
    Some(node.hosts.clone())
}

/// 测速直写：latency 覆盖为实测毫秒（0 = 未测，排序垫底保表序）。
pub fn set_latency(ip: &str, ms: u64) {
    let topo = match lock(&TABLE).as_ref() {
        Some(t) => t.clone(),
        None => return,
    };
    let Some(i) = topo.nodes.iter().position(|n| n.ip == ip) else {
        return;
    };
    topo.nodes[i].latency.store(ms, Ordering::Relaxed);
}

/// 测速目标：全部 IP 展开（ip/latency），表序；不过滤冷却/可用性。
pub fn probe_targets() -> Vec<NodeIp> {
    let topo = match lock(&TABLE).as_ref() {
        Some(t) => t.clone(),
        None => return Vec::new(),
    };
    let mut out: Vec<NodeIp> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for node in &topo.nodes {
        if !seen.insert(node.ip.as_str()) {
            continue;
        }
        out.push(NodeIp {
            ip: node.ip.clone(),
            latency: node.latency.load(Ordering::Relaxed),
            ech: node.ech.clone(),
        });
    }
    out
}

/// 受管（会进代理、有路由行）的域名？
pub fn is_managed(host: &str) -> bool {
    route_for(host).is_some()
}

pub fn is_content(host: &str) -> bool {
    route_for(host).is_some_and(|r| r.content)
}

/// 游标键只记串发域主键；内容域不占键；settings.lastIp 键序同此表。
pub fn cursor_keys() -> Vec<String> {
    let g = lock(&TABLE);
    let Some(t) = g.as_ref() else {
        return Vec::new();
    };
    t.rows
        .iter()
        .filter(|r| !r.content)
        .map(|r| r.key.clone())
        .collect()
}

/// PAC 用：走代理的裸域名名单，github 族全走代理。
pub fn pac_lists() -> Vec<String> {
    let g = lock(&TABLE);
    let Some(t) = g.as_ref() else {
        return Vec::new();
    };
    let mut proxy = Vec::new();
    for r in t.rows.iter() {
        if !proxy.contains(&r.bare) {
            proxy.push(r.bare.clone());
        }
    }
    proxy
}

/// 落盘用 content 名单快照：原样写回装载时的规则写法（含括号排除），不展开、不重排。
pub fn content_keys_snapshot() -> Vec<String> {
    let g = lock(&TABLE);
    let Some(t) = g.as_ref() else {
        return Vec::new();
    };
    t.content_raw.clone()
}

/// 落盘用节点侧快照。
pub fn nodes_snapshot() -> Vec<IpNode> {
    let g = lock(&TABLE);
    let Some(t) = g.as_ref() else {
        return Vec::new();
    };
    t.nodes.clone()
}

pub fn route_count() -> usize {
    lock(&TABLE).as_ref().map_or(0, |t| t.rows.len())
}

/// 概览数字：节点展开后的具体 IP 总数（去重）。
pub fn ip_count() -> usize {
    lock(&TABLE).as_ref().map_or(0, |t| {
        t.nodes
            .iter()
            .map(|n| n.ip.as_str())
            .collect::<std::collections::HashSet<_>>()
            .len()
    })
}

#[cfg(test)]
#[path = "../tests/pool/route.rs"]
mod tests;
