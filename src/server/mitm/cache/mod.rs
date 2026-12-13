//! 缓存层封面：缓存实例（根目录）、内容资格表；声明子文件。
//! 现状：entry（条目格式）、store（库存夹层）、take（取主流程）、fetch（分片拉取器）已就位；
//! 首页骨架层暂留 page_cache.rs（取侧由 take 调用），管（manage）按重构方案后续步骤搬入。
//!
//! 调用方向只有一条：总机 → 取(take) → 存(store) → 拉取器(fetch) → 通道池/上游。

pub(in crate::server::mitm) mod entry;
pub(in crate::server::mitm) mod take;
pub(crate) mod store;
pub(in crate::server::mitm) mod fetch;

// ---------- 内容资格表：哪些请求算"内容类"，该进缓存这扇门 ----------

/// 分片名单：三域全域接管（viewscreen 走只拉不存，githubassets 由库存接管）。
const SHARD_HOSTS: &[&str] = &[
    "github.githubassets.com",
    "camo.githubusercontent.com",
    "viewscreen.githubusercontent.com",
];

/// 媒体扩展名：任何域的路径以此结尾就进分片（覆盖 raw 图片、user-images 视频等）。
const MEDIA_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".mp4", ".webm", ".mov",
];

/// 分片资格：域级全域 + 任何域媒体扩展名路径（query 不算）。
pub(in crate::server::mitm) fn takes(host: &str, path_with_query: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if SHARD_HOSTS.contains(&h.as_str()) {
        return true;
    }
    let path = path_with_query.split('?').next().unwrap_or("");
    let lower = path.to_ascii_lowercase();
    MEDIA_EXTS.iter().any(|e| lower.ends_with(e))
}

// ---------- 缓存实例 ----------

/// 缓存实例：持根目录。启动时建实例（进程级一个），根目录由启动处给定；
/// 测试各自 new 一份自带目录。
pub(crate) struct Cache {
    root: std::path::PathBuf,
}

impl Cache {
    pub(in crate::server::mitm) fn new(root: std::path::PathBuf) -> Self {
        Self { root }
    }

    /// 缓存根目录（.cache/）。
    pub(in crate::server::mitm) fn root(&self) -> &std::path::Path {
        &self.root
    }
}

/// 进程级缓存实例：根目录取可执行文件旁的 .cache/。
pub(crate) static CACHE: std::sync::LazyLock<Cache> = std::sync::LazyLock::new(|| {
    Cache::new(crate::settings::exe_dir().join(".cache"))
});

/// 测试用目录覆盖，生产构建不存在。
#[cfg(test)]
pub(crate) static CACHE_DIR_OVERRIDE: std::sync::Mutex<Option<std::path::PathBuf>> =
    std::sync::Mutex::new(None);

/// 缓存根目录；测试可覆盖。
pub(in crate::server::mitm) fn page_cache_dir() -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = CACHE_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return d;
    }
    CACHE.root().to_path_buf()
}

#[cfg(test)]
#[path = "../../../tests/tmpdir.rs"]
pub(crate) mod tmpdir;
