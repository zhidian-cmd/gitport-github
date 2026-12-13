//! 测试夹具共用：目录覆盖互斥锁 + 唯一临时目录（页面缓存/库存测试同款）。

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

pub(crate) fn dir_guard() -> MutexGuard<'static, ()> {
    static DIR_LOCK: Mutex<()> = Mutex::new(());
    DIR_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// 唯一临时目录（进程号 + 标签），先清旧残留。
pub(crate) fn fresh_dir(prefix: &str, tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{}{}_{}", prefix, std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}
