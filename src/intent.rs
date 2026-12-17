//! 分诊表：从 routes.json 读回的四键表，按"剥掉查询串的精确网址"查表定去向。
//!
//! 四个键：拦截 / 下载 / 缓存 / 通用分片；键的值是一批网址模式，写在 routes.json 的 intentTable。
//! 请求网址先剥掉 `?` 及其后全部内容——token、签名、过期时间这些凭据都在这一段，剥掉后同一资源恒得同一网址。
//! 命中哪键走哪类：拦截→本地 204，下载→下载器转交，缓存→缓存机构，通用分片→分片拉取器；
//! 四键都不中→直连。表缺段/坏损由装载层回代码默认表。
//!
//! 表项写法：
//!   `域名`                 —— 全域：该域任意路径都算命中
//!   `域名/路径`            —— 精确网址（剥掉查询串后比）
//!   `域名/路径*后缀`       —— 通配：`*` 匹配任意串
//!   `域名/路径.{字典名}`   —— 后缀字典：一条展开成多条（见 DICTS，字典仍在代码）
//!   `*.{字典名}`           —— 通配后缀字典：任意域，路径以此后缀结尾

use std::sync::{LazyLock, Mutex};

/// 去向（表的三个键）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Intent {
    /// 拦截：本地吞掉，回 204。
    Intercept,
    /// 下载：转交下载器；同时是建通道走竞速的域。
    Download,
    /// 缓存：进缓存机构。
    Cache,
    /// 通用分片：直接调分片拉取器（不查库存、不落盘），给 pixiv 图片/资产用。
    Shard,
}

/// 后缀字典：表项里 `.{名字}` 引用这里的一组后缀。写一条代表多条网址。
const DICTS: &[(&str, &[&str])] = &[
    ("asset", &["js", "mjs", "css", "woff", "woff2", "ttf", "otf"]),
    (
        "media",
        &["png", "jpg", "jpeg", "gif", "webp", "svg", "mp4", "webm", "mov"],
    ),
];

fn intent_from_name(name: &str) -> Option<Intent> {
    match name {
        "intercept" => Some(Intent::Intercept),
        "download" => Some(Intent::Download),
        "cache" => Some(Intent::Cache),
        "shard" => Some(Intent::Shard),
        _ => None,
    }
}

/// 把 settings 表行展开后缀字典成 (去向, 模式清单)；字典名不认识的模式原样保留。
fn expand(rows: Vec<(String, Vec<String>)>) -> Vec<(Intent, Vec<String>)> {
    rows.into_iter()
        .filter_map(|(name, items)| {
            let intent = intent_from_name(&name)?;
            let mut out = Vec::new();
            for item in items {
                if let (Some(open), Some(close)) = (item.find(".{"), item.find('}')) {
                    let dict_name = &item[open + 2..close];
                    let dict = DICTS
                        .iter()
                        .find(|(n, _)| *n == dict_name)
                        .map(|(_, s)| *s);
                    if let Some(dict) = dict {
                        for ext in dict {
                            out.push(format!("{}.{ext}", &item[..open]));
                        }
                        continue;
                    }
                }
                out.push(item);
            }
            Some((intent, out))
        })
        .collect()
}

use crate::robot::route_store::IntentRow;

/// 分诊表真源（原始行，未展开）：由 routes.json 装载时 install，人手改磁盘重启生效。
/// 生产运行中不变；测试可替换。展开结果按代际缓存，读多写极少。
static ROWS: LazyLock<Mutex<Vec<IntentRow>>> = LazyLock::new(|| Mutex::new(default_rows()));
static GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CACHE: LazyLock<Mutex<(u64, Vec<(Intent, Vec<String>)>)>> =
    LazyLock::new(|| Mutex::new((u64::MAX, Vec::new())));

/// 装载分诊表（routes.json 解析后调用），代际自增让展开缓存失效。
pub(crate) fn install_rows(rows: Vec<IntentRow>) {
    *ROWS.lock().unwrap_or_else(|p| p.into_inner()) = rows;
    GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// 当前分诊表原始行快照（供 routes.json 写回；人手可编辑）。
pub(crate) fn rows_snapshot() -> Vec<IntentRow> {
    ROWS.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// 代码默认分诊表：routes.json 缺 intentTable 段或全坏时兜底。
pub(crate) fn default_rows() -> Vec<IntentRow> {
    let row = |intent: &str, pats: &[&str]| IntentRow {
        intent: intent.to_string(),
        patterns: pats.iter().map(|s| s.to_string()).collect(),
    };
    vec![
        row(
            "intercept",
            &[
                "collector.github.com",
                "alive.github.com",
                "ads.pixiv.net",
                "api.github.com/_private/browser/*",
            ],
        ),
        row(
            "download",
            &[
                "codeload.github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
                "github.com/*/releases/download/*",
            ],
        ),
        row(
            "cache",
            &[
                "github.com/",
                "github.com/assets-cdn/worker/*",
                "viewscreen.githubusercontent.com/*.{asset}",
                "github.githubassets.com",
                "camo.githubusercontent.com",
                "avatars.githubusercontent.com",
                "user-images.githubusercontent.com",
                "private-user-images.githubusercontent.com",
                "media.githubusercontent.com",
                "raw.githubusercontent.com",
                "*.{media}",
            ],
        ),
        row(
            "shard",
            &[
                "*.pximg.net/*",
                "www.pixiv.net/*.{media}",
                "www.pixiv.net/*.{asset}",
                "embed.pixiv.net/*.{media}",
                "embed.pixiv.net/*.{asset}",
            ],
        ),
    ]
}

fn expanded() -> std::sync::MutexGuard<'static, (u64, Vec<(Intent, Vec<String>)>)> {
    let gen = GEN.load(std::sync::atomic::Ordering::Relaxed);
    let mut g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if g.0 != gen {
        g.0 = gen;
        let rows = rows_snapshot()
            .into_iter()
            .map(|r| (r.intent, r.patterns))
            .collect();
        g.1 = expand(rows);
    }
    g
}

/// 通配匹配：`*` 匹配任意串，其余字节按序相等。
fn glob_match(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut i, mut j) = (0, 0);
    let mut star: Option<usize> = None;
    let mut retry = 0usize;
    while j < t.len() {
        if i < p.len() && (p[i] == b'*' || p[i] == t[j]) {
            if p[i] == b'*' {
                star = Some(i);
                retry = j;
                i += 1;
            } else {
                i += 1;
                j += 1;
            }
        } else if let Some(s) = star {
            i = s + 1;
            retry += 1;
            j = retry;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == b'*' {
        i += 1;
    }
    i == p.len()
}

/// 查表：给域名和路径（可带查询串），返回命中的去向；三键都不中返回 None（直连）。
pub(crate) fn intent_of(host: &str, path: &str) -> Option<Intent> {
    let h = host.to_ascii_lowercase();
    let mut clean = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    if clean.is_empty() {
        clean.push('/');
    }
    let url = format!("{h}{clean}");
    let cache = expanded();
    for (intent, pats) in cache.1.iter() {
        for pat in pats {
            let hit = if pat.contains('/') {
                glob_match(pat, &url)
            } else {
                pat == &h
            };
            if hit {
                return Some(*intent);
            }
        }
    }
    None
}

/// 内容资格用：路径（剥掉查询串）是否以媒体后缀字典里的后缀结尾。
pub(crate) fn is_media_suffix(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    let (_, suffixes): &(&str, &[&str]) = &DICTS[1]; // DICTS[1] = media 字典
    suffixes.iter().any(|e| p.ends_with(*e))
}

#[cfg(test)]
#[path = "tests/intent.rs"]
mod intent_tests;
