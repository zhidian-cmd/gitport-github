//! 库存层：受管资产的唯一磁盘缓存（githubassets 先行）——设计前提是浏览器缓存让位后它是主缓存。
//! 键 = 完整 URL（githubassets 的 URL 即内容指纹，永不过期），容量 256MB 按"最近使用"淘汰；
//! 未命中由独立任务后台拉取，与浏览器解耦：跳转掐断只丢等待者，库存照常入库；
//! 同 URL 并发合并等一份（首者登记任务，后来者订阅同一结果）。

use super::entry;
use crate::fsx;
use crate::util::lock;
use bytes::Bytes;
use std::collections::HashMap;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
#[cfg(test)]
use std::time::Duration;
use std::time::SystemTime;

/// 库存总量上限；越界后清到留 1/8 余量，免得每写一条就触发一次清点。
const STORE_CAP_BYTES: u64 = 256 * 1024 * 1024;

#[cfg(test)]
static STORE_CAP_OVERRIDE: AtomicU64 = AtomicU64::new(0);

#[cfg(not(test))]
fn cap() -> u64 {
    STORE_CAP_BYTES
}

#[cfg(test)]
fn cap() -> u64 {
    let o = STORE_CAP_OVERRIDE.load(Ordering::Relaxed);
    if o != 0 {
        o
    } else {
        STORE_CAP_BYTES
    }
}

/// 缓存条目：状态码恒 200 才入库；hdrs 为响应头快照（Set-Cookie 已由调用侧剔除）。
#[derive(Clone)]
pub struct Cached {
    pub status: u16,
    pub hdrs: Vec<Vec<String>>,
    pub body: Bytes,
}

/// 测试用目录覆盖，生产构建不存在。
#[cfg(test)]
static STORE_DIR_OVERRIDE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

pub(super) fn store_dir() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = STORE_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return d;
    }
    super::page_cache::page_cache_dir().join("store")
}

static ACL_APPLIED: OnceLock<()> = OnceLock::new();

fn ensure_dir(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    if ACL_APPLIED.set(()).is_ok() {
        let _ = crate::winsec::restrict_dir_to_current_user(&dir.to_string_lossy());
    }
    true
}

/// key → 文件名：稳定 64 位摘要 16 hex（与页面缓存同一套摘要手法）。
fn file_name(url: &str) -> String {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(&url, &mut h);
    format!("{:016x}", std::hash::Hasher::finish(&h))
}

/// 分片器内部的库存门：githubassets（URL 即内容指纹，永不过期）。
pub(super) fn is_cacheable(host: &str) -> bool {
    host == "github.githubassets.com"
}

/// 总机直答的库存门（githubassets 在分片器内部，不在此列）。
pub(super) fn gate(host: &str) -> bool {
    matches!(
        host,
        "camo.githubusercontent.com"
            | "avatars.githubusercontent.com"
            | "user-images.githubusercontent.com"
            | "private-user-images.githubusercontent.com"
            | "raw.githubusercontent.com"
    )
}

/// 保鲜期（毫秒）：raw 同名会改内容取短；私图签名 URL 取保守短值；其余 24h。
fn ttl_ms(host: &str) -> u64 {
    match host {
        "raw.githubusercontent.com" => 10 * 60 * 1000,
        "private-user-images.githubusercontent.com" => 30 * 60 * 1000,
        _ => 24 * 60 * 60 * 1000,
    }
}

/// 过期判定：纯函数供钉子。at=0（无出生戳）按不过期处理。
fn is_expired(host: &str, at_ms: u64, now_ms: u64) -> bool {
    at_ms != 0 && now_ms.saturating_sub(at_ms) > ttl_ms(host)
}

/// 单条入库上限：大件不收，照旧直连流式。
const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;

/// 出生戳伪头：入库时写进条目元数据，命中读出判 TTL 后剥离，不回给浏览器。
const STORED_AT: &str = "x-gitport-stored";

/// 入库内容门：githubassets 只收 js/css/font（text/html 200 是错误页）；其余域照单全收。
fn storeable_hdrs(host: &str, hdrs: &[Vec<String>]) -> bool {
    if host != "github.githubassets.com" {
        return true;
    }
    hdrs.iter()
        .filter(|p| p[0].eq_ignore_ascii_case("content-type"))
        .any(|p| {
            let ct = p[1].to_ascii_lowercase();
            ct.contains("javascript") || ct.contains("css") || ct.contains("font")
        })
}

// ---------- 总量台账：按目录惰性清点，写后增量、越界重清 ----------

static TOTALS: LazyLock<Mutex<Option<(std::path::PathBuf, u64)>>> =
    LazyLock::new(|| Mutex::new(None));

fn scan_total(dir: &std::path::Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

fn total_of(dir: &std::path::Path) -> u64 {
    let mut g = lock(&TOTALS);
    match &*g {
        Some((d, n)) if d == dir => *n,
        _ => {
            let n = scan_total(dir);
            *g = Some((dir.to_path_buf(), n));
            n
        }
    }
}

fn set_total(dir: &std::path::Path, n: u64) {
    *lock(&TOTALS) = Some((dir.to_path_buf(), n));
}

/// 越界清点淘汰：按 mtime 从旧到新删，删到留出 1/8 余量为止；台账重算。
fn evict_if_over(dir: &std::path::Path) {
    let cap = cap();
    let mut total = total_of(dir);
    if total <= cap {
        return;
    }
    let floor = cap.saturating_sub(cap / 8);
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, std::path::PathBuf, u64)> = rd
        .flatten()
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((m.modified().ok()?, e.path(), m.len()))
        })
        .collect();
    files.sort_by_key(|(t, _, _)| *t);
    for (_, p, len) in files {
        if total <= floor {
            break;
        }
        if std::fs::remove_file(&p).is_ok() {
            total = total.saturating_sub(len);
        }
    }
    set_total(dir, total);
}

// ---------- 读：秒回 ----------

/// 命中 = (状态, 头快照, 体)；键不符（碰撞）/损坏/TTL 过期当 miss，坏条目删文件自愈。
/// 命中即摸新 mtime（最近使用）。出生戳判 TTL 后剥离。
pub(super) fn take(url: &str) -> Option<Cached> {
    let dir = store_dir();
    let path = dir.join(file_name(url));
    let raw = std::fs::read(&path).ok()?;
    let e = match entry::decode(&raw, url) {
        Ok(e) => e,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return None;
        }
    };
    // TTL：出生戳在条目头里，判完剥离。
    let host = url
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let mut at_ms = 0u64;
    let mut hdrs: Vec<Vec<String>> = Vec::with_capacity(e.headers.len());
    for (k, v) in e.headers {
        if k.as_str() == STORED_AT {
            at_ms = v.to_str().ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            continue;
        }
        hdrs.push(vec![k.as_str().to_string(), v.to_str().unwrap_or("").to_string()]);
    }
    let now = SystemTime::now();
    let now_ms = now
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if is_expired(&host, at_ms, now_ms) {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(now)));
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(now)));
    Some(Cached {
        status: 200,
        hdrs,
        body: e.body,
    })
}

// ---------- 写：入库 + 越界淘汰 ----------

/// 入库；非 200、超单条上限、类型门不过不收。
/// 台账在写前取基线（写后扫描会把本条算两次），覆盖同名 URL 时扣旧账。
pub(super) fn put(url: &str, host: &str, status: u16, hdrs: &[Vec<String>], body: &[u8]) {
    if status != 200 || body.len() > MAX_ENTRY_BYTES || !storeable_hdrs(host, hdrs) {
        return;
    }
    let dir = store_dir();
    if !ensure_dir(&dir) {
        return;
    }
    // 出生戳写进条目元数据（take 判 TTL 后剥离）。
    let now_ms = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut hdrs: Vec<Vec<String>> = hdrs.to_vec();
    hdrs.push(vec![STORED_AT.to_string(), now_ms.to_string()]);
    let path = dir.join(file_name(url));
    let pre = total_of(&dir);
    let existed = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let buf = entry::encode(url, &hdrs, body);
    if fsx::write_atomic(&path, &buf).is_err() {
        return;
    }
    set_total(&dir, pre.saturating_sub(existed) + buf.len() as u64);
    evict_if_over(&dir);
}

// ---------- 在途合并：同 URL 并发等一份 ----------

type PendingTx = tokio::sync::watch::Sender<Option<Result<Cached, String>>>;

static PENDING: LazyLock<Mutex<HashMap<String, PendingTx>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 在途合并原子原语：同 URL 有任务 = Joined（订阅）；没有 = Started（登记，调用方派任务）。
/// 单锁内完成查+登，杜绝两请求同时 miss 各自派任务。
pub(super) enum Begin {
    Joined(tokio::sync::watch::Receiver<Option<Result<Cached, String>>>),
    Started(tokio::sync::watch::Receiver<Option<Result<Cached, String>>>),
}

pub(super) fn begin(url: &str) -> Begin {
    let mut g = lock(&PENDING);
    if let Some(tx) = g.get(url) {
        return Begin::Joined(tx.subscribe());
    }
    let (tx, rx) = tokio::sync::watch::channel(None);
    g.insert(url.to_string(), tx);
    Begin::Started(rx)
}

/// 任务收尾：发结果给全部订阅者并摘牌；任务 panic 时 sender 随 task 析构，
/// 订阅者 changed() 返回 Err 自行按失败处理，不会楔死。
pub(super) fn finish(url: &str, res: Result<Cached, String>) {
    if let Some(tx) = lock(&PENDING).remove(url) {
        let _ = tx.send(Some(res));
    }
}

/// 等待在途结果；返回 None = 在途任务消失（panic/摘牌），按失败处理。
pub(super) async fn wait(
    mut rx: tokio::sync::watch::Receiver<Option<Result<Cached, String>>>,
) -> Option<Result<Cached, String>> {
    loop {
        if let Some(res) = rx.borrow().as_ref() {
            return Some(res.clone());
        }
        if rx.changed().await.is_err() {
            return None;
        }
    }
}

#[cfg(test)]
pub(crate) fn backdate(dir: &std::path::Path, url: &str) {
    let past = SystemTime::now() - Duration::from_secs(3600);
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(file_name(url)))
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(past)));
}

#[cfg(test)]
#[path = "../../tests/server/mitm/store_tests.rs"]
mod store_tests;
