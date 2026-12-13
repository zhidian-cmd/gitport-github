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

/// 本批只收 githubassets（URL 即内容指纹，永不过期）；camo/viewscreen 等媒体域后批接入。
pub(super) fn is_cacheable(host: &str) -> bool {
    host == "github.githubassets.com"
}

/// 入库内容门：只收 js/css/font——githubassets 上的 text/html 200 是错误页，不收。
fn storeable_hdrs(hdrs: &[Vec<String>]) -> bool {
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

/// 命中 = (头快照, 体)；键不符（哈希碰撞）或损坏当 miss，坏条目删文件自愈。命中即摸新 mtime。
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
    let now = SystemTime::now();
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(now)));
    Some(Cached {
        status: 200,
        hdrs: e
            .headers
            .iter()
            .map(|(k, v)| {
                vec![k.as_str().to_string(), v.to_str().unwrap_or("").to_string()]
            })
            .collect(),
        body: e.body,
    })
}

// ---------- 写：入库 + 越界淘汰 ----------

/// 入库；非 200 或非资产类型不收（调用侧已保证 200 才来，双保险）。
/// 台账在写前取基线（写后扫描会把本条算两次），覆盖同名 URL 时扣旧账。
pub(super) fn put(url: &str, status: u16, hdrs: &[Vec<String>], body: &[u8]) {
    if status != 200 || !storeable_hdrs(hdrs) {
        return;
    }
    let dir = store_dir();
    if !ensure_dir(&dir) {
        return;
    }
    let path = dir.join(file_name(url));
    let pre = total_of(&dir);
    let existed = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let buf = entry::encode(url, hdrs, body);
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

/// 已有在途任务 = 订阅它的结果。
pub(super) fn join(url: &str) -> Option<tokio::sync::watch::Receiver<Option<Result<Cached, String>>>> {
    lock(&PENDING).get(url).map(|tx| tx.subscribe())
}

/// 登记新任务（调用前先 join 确认无在途）。
pub(super) fn start(url: &str) -> tokio::sync::watch::Receiver<Option<Result<Cached, String>>> {
    let (tx, rx) = tokio::sync::watch::channel(None);
    lock(&PENDING).insert(url.to_string(), tx);
    rx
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
