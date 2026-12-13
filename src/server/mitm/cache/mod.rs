//! 缓存层封面：缓存实例（根目录 + 管的邮箱）、URL 表、内容资格表；声明子文件。
//! 子文件：entry（条目格式）、take（取主流程）、store（库存夹层+首页随请求入库）、
//! fetch（分片拉取器）、manage（管：过期判定 + 后台重拉/删除 + 定时清扫）。
//!
//! 调用方向只有一条：总机 → 取(take) → 存(store) → 拉取器(fetch) → 通道池/上游；
//! 取给管(manage)只投邮箱，管调存做后台重拉。

pub(in crate::server::mitm) mod entry;
pub(in crate::server::mitm) mod manage;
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

// ---------- 缓存实例与管的邮箱 ----------

/// 取投给管的命中留痕；管判保鲜期决定摸新、后台重拉还是删除。
#[derive(Debug)]
pub(crate) enum Mail {
    /// 资源行命中：(完整 URL, host, 条目出生时刻毫秒)。过期由管后台重拉覆盖。
    Resource {
        url: String,
        host: String,
        stored_at_ms: u64,
    },
    /// 首页随请求行命中：(完整 URL, 条目出生时刻毫秒)。过期由管直接删——
    /// 后台没有登录态，重拉回来的是未登录落地页，不能存。
    Home { url: String, stored_at_ms: u64 },
}

/// 缓存实例：持根目录与管的邮箱。启动时建实例（进程级一个），根目录由启动处给定。
pub(crate) struct Cache {
    root: std::path::PathBuf,
    mail: tokio::sync::mpsc::UnboundedSender<Mail>,
}

impl Cache {
    fn new(root: std::path::PathBuf, mail: tokio::sync::mpsc::UnboundedSender<Mail>) -> Self {
        Self { root, mail }
    }

    /// 缓存根目录（.cache/）。
    pub(in crate::server::mitm) fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// 取给管投邮箱，不等回音；投递失败只影响下一轮清扫兜底。
    pub(crate) fn notify(&self, mail: Mail) {
        let _ = self.mail.send(mail);
    }
}

static CACHE_CELL: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();

/// 启动时建缓存实例：根目录由启动处给，顺带起管（常驻收邮箱 + 定时清扫）。
/// 管的任务用显式 runtime 派发——调用点在 main 里，隐式 runtime 上下文尚未建立。
pub(crate) fn init(root: std::path::PathBuf, log: crate::util::LogFn, rt: &tokio::runtime::Runtime) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    manage::start(rt, rx, log.clone());
    let _ = CACHE_CELL.set(Cache::new(root, tx));
    log("[缓存] 实例就绪, 管已启动");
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
