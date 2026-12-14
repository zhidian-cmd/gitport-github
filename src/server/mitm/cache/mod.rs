//! 缓存层封面：缓存实例（根目录）、URL 表、内容资格表、缓存门准入；声明子文件。
//! 子文件：entry（条目格式）、take（取主流程）、store（库存夹层+首页随请求入库+续期）、
//! fetch（分片拉取器+整包拉取）、manage（按需唤起的清扫包）。
//! 管无常驻任务：取命中时顺手判过期（过期唤起续期/删除），清扫按节流唤起。
//!
//! 调用方向只有一条：总机 → 取(take) → 存(store) → 拉取器(fetch) → 通道池/上游；
//! 取命中过期当场唤起存的续期/删除；管只剩节流清扫与超量淘汰。

pub(in crate::server::mitm) mod entry;
pub(in crate::server::mitm) mod manage;
pub(in crate::server::mitm) mod take;
pub(crate) mod store;
pub(in crate::server::mitm) mod fetch;

// ---------- 内容资格表：哪些请求算"内容类"，该进缓存这扇门 ----------

/// 媒体扩展名：任何域的路径以此结尾就算内容类（覆盖 raw 图片、user-images 视频等）。
const MEDIA_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".mp4", ".webm", ".mov",
];

/// 内容资格表：URL 表没命中的请求里，哪些还算"内容类"。域级全域（githubassets/
/// viewscreen/camo）已全部进 URL 表，这里只剩媒体后缀路径判断（query 不算）。
pub(in crate::server::mitm) fn takes(path_with_query: &str) -> bool {
    let path = path_with_query.split('?').next().unwrap_or("");
    let lower = path.to_ascii_lowercase();
    MEDIA_EXTS.iter().any(|e| lower.ends_with(e))
}

/// 缓存门准入：GET、不带 Range、不带 no-cache（强刷要绕过缓存——现状规则）。
/// 总机缓存门按此判定，测试钉住边界。
pub(in crate::server::mitm) fn gate_open(method: &http::Method, headers: &http::HeaderMap) -> bool {
    method == http::Method::GET
        && !headers.contains_key("range")
        && !headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .map(|c| c.to_ascii_lowercase().contains("no-cache"))
            .unwrap_or(false)
}

// ---------- 缓存实例 ----------

/// 缓存实例：持根目录。启动时建实例（进程级一个），根目录由启动处给定。
/// 管无常驻任务——过期处理由取命中时按需唤起（见 take.rs），清扫按节流唤起（见 manage.rs）。
pub(crate) struct Cache {
    root: std::path::PathBuf,
}

impl Cache {
    fn new(root: std::path::PathBuf) -> Self {
        Self { root }
    }

    /// 缓存根目录（.cache/）。
    pub(in crate::server::mitm) fn root(&self) -> &std::path::Path {
        &self.root
    }
}

static CACHE_CELL: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();

/// 启动时建缓存实例：根目录由启动处给。不 spawn 任何任务——
/// 过期处理与清扫都在请求路径上按需唤起，启动期零异步依赖。
pub(crate) fn init(root: std::path::PathBuf, log: crate::util::LogFn) {
    let _ = CACHE_CELL.set(Cache::new(root));
    log("[缓存] 实例就绪");
}

/// 缓存实例；必须先 init。取/存的运行时路径都经它。
pub(crate) fn cache() -> &'static Cache {
    CACHE_CELL
        .get()
        .expect("缓存实例未初始化(启动时应调 cache::init)")
}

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
    cache().root().to_path_buf()
}

#[cfg(test)]
#[path = "../../../tests/tmpdir.rs"]
pub(crate) mod tmpdir;

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/gate_tests.rs"]
mod gate_tests;
