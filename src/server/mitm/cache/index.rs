//! 全缓存索引表：常驻内存，5 秒 debounce 落盘；取函数统一查这里拿缓存名与时间戳。
//! 三大板块（images / assets / keep），assets 下再分 github / githubassets / viewscreen；
//! 每条记 url → (板块, 哈希缓存名, 时间戳毫秒)。时间戳唯一权威在这里，不再读文件 mtime。
//! 索引文件损坏/缺失：扫各夹层目录、读文件头 key 重建，时间戳用文件 mtime 兜底。

use crate::fsx;
use crate::util::lock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const INDEX_FILE: &str = "cache_index.json";
/// 5 秒 debounce：内存最后一次改动后安静满 5 秒才整份落盘；退出不额外落盘。
pub(crate) const DEBOUNCE_MS: u64 = 5_000;

#[derive(Clone, Serialize, Deserialize, Default, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// 所属板块（存时按 host/path 定死；淘汰/清扫按它筛选）。
    pub(crate) shelf: String,
    /// 缓存文件名（stable_hash16(url)，存时算一次，取时查表拿）。
    pub(crate) name: String,
    /// 时间戳毫秒（命中/入库/304 确认时刷成现在；淘汰/过期判定读它）。
    pub(crate) ts: u64,
}

#[derive(Clone, Serialize, Deserialize, Default, Debug)]
struct Doc {
    /// url → 条目；板块记在 Entry.shelf，取只看 url、淘汰按 shelf 过滤。
    rows: HashMap<String, Entry>,
}

struct State {
    doc: Doc,
    /// 内存最后一次改动时刻（毫秒）；0 = 无待落盘改动。
    dirty_since: u64,
    /// debounce 纪元：落盘任务据此判断是否需要再等。
    epoch: u64,
    /// 落盘任务是否已在途（避免重复 spawn）。
    flush_pending: bool,
}

static INDEX: LazyLock<Mutex<State>> = LazyLock::new(|| {
    Mutex::new(State {
        doc: Doc::default(),
        dirty_since: 0,
        epoch: 0,
        flush_pending: false,
    })
});
static ROOT: LazyLock<Mutex<Option<PathBuf>>> = LazyLock::new(|| Mutex::new(None));

fn idx_path() -> PathBuf {
    lock(&ROOT).clone().unwrap_or_default().join(INDEX_FILE)
}

/// 启动装索引：读盘成功直接用；否则扫盘重建。不 spawn 任务。
pub(crate) fn init(root: &Path, log: crate::util::LogFn) {
    *lock(&ROOT) = Some(root.to_path_buf());
    let path = idx_path();
    let loaded = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Doc>(&b).ok());
    let mut rebuilt = false;
    {
        let mut g = lock(&INDEX);
        match loaded {
            Some(doc) => {
                let n = doc.rows.len();
                g.doc = doc;
                log(&format!("[缓存] 索引载入 {n} 条"));
            }
            None => {
                g.doc = rebuild(root);
                let n = g.doc.rows.len();
                rebuilt = true;
                log(&format!("[缓存] 索引重建 {n} 条"));
            }
        }
        g.dirty_since = 0;
        g.epoch = 0;
    }
    // 重建出来的索引也要落一次盘（走 5 秒 debounce，不阻塞启动/退出），
    // 否则每次启动都得重新扫盘。载入的索引本来就来自盘，无需再写。
    if rebuilt {
        schedule_flush();
    }
}

/// 扫各夹层目录，读文件头 key(url) 重建；时间戳用文件 mtime 兜底。
fn rebuild(root: &Path) -> Doc {
    let mut doc = Doc::default();
    // 还扫根目录自身：测试用扁平目录覆盖时文件直接落在根（生产根无缓存文件，扫了也无妨）。
    for sh in ["", "images", "keep", "assets/github", "assets/githubassets", "assets/viewscreen"] {
        let Ok(rd) = std::fs::read_dir(root.join(sh)) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(url) = super::entry::key_of_file(&e.path()) else { continue };
            let ts = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            // 根目录扫到的（测试扁平覆盖）归 images，生产根无缓存文件。
            let shelf = if sh.is_empty() { "images" } else { sh };
            doc.rows.insert(
                url,
                Entry { shelf: shelf.to_string(), name, ts },
            );
        }
    }
    doc
}

/// debounce 纯判定：距上次内存改动已满 5 秒。
pub(crate) fn debounce_due(dirty_since: u64, now: u64) -> bool {
    dirty_since != 0 && now.saturating_sub(dirty_since) >= DEBOUNCE_MS
}

fn schedule_flush() {
    let mut g = lock(&INDEX);
    let now = crate::util::now_ms();
    g.dirty_since = now;
    g.epoch = g.epoch.wrapping_add(1);
    #[cfg(not(test))]
    {
        if g.flush_pending {
            return;
        }
        g.flush_pending = true;
        drop(g);
        std::thread::spawn(|| flush_loop());
    }
}

#[cfg(not(test))]
fn flush_loop() {
    use std::time::Duration;
    loop {
        std::thread::sleep(Duration::from_millis(DEBOUNCE_MS));
        let (epoch, snap, path) = {
            let g = lock(&INDEX);
            let now = crate::util::now_ms();
            let bytes = if debounce_due(g.dirty_since, now) {
                serde_json::to_vec(&g.doc).ok()
            } else {
                None
            };
            (g.epoch, bytes, idx_path())
        };
        if let Some(bytes) = snap {
            let ok = path
                .parent()
                .map(|d| std::fs::create_dir_all(d).is_ok())
                .unwrap_or(false)
                && fsx::write_atomic(&path, &bytes).is_ok();
            let mut g = lock(&INDEX);
            if ok && g.epoch == epoch {
                g.dirty_since = 0;
            }
            g.flush_pending = false;
            return;
        }
        if !lock(&INDEX).flush_pending {
            return;
        }
    }
}

/// 立即落盘（测试用；退出不调用）。
#[cfg(test)]
pub(crate) fn flush_now() {
    let (bytes, path) = {
        let g = lock(&INDEX);
        (serde_json::to_vec(&g.doc).expect("索引可序列化"), idx_path())
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = fsx::write_atomic(&path, &bytes);
    let mut g = lock(&INDEX);
    g.dirty_since = 0;
}

/// 测试专用：设根目录 + 清内存态（隔离用）。
#[cfg(test)]
pub(crate) fn init_test(root: &Path) {
    *lock(&ROOT) = Some(root.to_path_buf());
    let mut g = lock(&INDEX);
    g.doc = Doc::default();
    g.dirty_since = 0;
    g.epoch = 0;
    g.flush_pending = false;
}

/// 测试专用：把某条索引时间戳改成指定值（模拟旧条目，替代原来的 backdate 改文件 mtime）。
#[cfg(test)]
pub(crate) fn set_ts(url: &str, ts: u64) {
    let mut g = lock(&INDEX);
    if let Some(e) = g.doc.rows.get_mut(url) {
        e.ts = ts;
    }
}

/// 查：命中返回条目（缓存名+时间戳+板块），只看 url。
pub(crate) fn get(url: &str) -> Option<Entry> {
    lock(&INDEX).doc.rows.get(url).cloned()
}

/// 登记（存函数用）：写板块+名+时间戳，标脏。shelf 由 store 按 host/path 定死并传入。
pub(crate) fn put(url: &str, shelf: &str, name: String, ts: u64) {
    {
        let mut g = lock(&INDEX);
        g.doc.rows.insert(
            url.to_string(),
            Entry { shelf: shelf.to_string(), name, ts },
        );
    }
    schedule_flush();
}

/// 就地刷时间戳为现在（取命中资产 / 管 304 确认），只改内存标脏，不写盘。
pub(crate) fn touch(url: &str) -> bool {
    let hit = {
        let mut g = lock(&INDEX);
        if let Some(e) = g.doc.rows.get_mut(url) {
            e.ts = crate::util::now_ms();
            true
        } else {
            false
        }
    };
    if hit {
        schedule_flush();
    }
    hit
}

/// 删索引记录（淘汰/过期删除时与删文件同调）。
pub(crate) fn remove(url: &str) {
    {
        let mut g = lock(&INDEX);
        g.doc.rows.remove(url);
    }
    schedule_flush();
}

/// 列某板块全部条目快照（淘汰/清扫按时间戳排序）。shelf 由 store 按 host/path 传入。
pub(crate) fn entries(shelf: &str) -> Vec<(String, Entry)> {
    let g = lock(&INDEX);
    g.doc
        .rows
        .iter()
        .filter(|(_, e)| e.shelf == shelf)
        .map(|(u, e)| (u.clone(), e.clone()))
        .collect()
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/index.rs"]
mod index_tests;
