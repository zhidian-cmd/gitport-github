//! 缓存层封面：声明子文件与缓存根目录。
//! 现状：entry（条目格式）、store（库存夹层）、fetch（分片拉取器）已就位；
//! 首页骨架层暂留 page_cache.rs，取/管两流程按重构方案后续步骤搬入。

pub(in crate::server::mitm) mod entry;
pub(crate) mod store;
pub(in crate::server::mitm) mod fetch;

/// 测试用目录覆盖，生产构建不存在。
#[cfg(test)]
pub(crate) static CACHE_DIR_OVERRIDE: std::sync::Mutex<Option<std::path::PathBuf>> =
    std::sync::Mutex::new(None);

/// 缓存根目录（.cache/）；测试可覆盖。
pub(in crate::server::mitm) fn page_cache_dir() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = CACHE_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return d;
    }
    crate::settings::exe_dir().join(".cache")
}

#[cfg(test)]
#[path = "../../../tests/tmpdir.rs"]
pub(crate) mod tmpdir;
