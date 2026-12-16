//! 分诊表：写死在代码里的一张三键静态表，按"剥掉查询串的精确网址"查表定去向。
//!
//! 三个键：拦截 / 下载 / 缓存；键的值是一批网址模式。请求网址先剥掉 `?` 及其后全部
//! 内容——token、签名、过期时间这些凭据都在这一段，剥掉后同一资源恒得同一网址。
//! 命中哪键走哪类：拦截→本地 204，下载→下载器转交，缓存→缓存机构；三键都不中→直连。
//!
//! 表项写法：
//!   `域名`                 —— 全域：该域任意路径都算命中
//!   `域名/路径`            —— 精确网址（剥掉查询串后比）
//!   `域名/路径*后缀`       —— 通配：`*` 匹配任意串
//!   `域名/路径.{字典名}`   —— 后缀字典：一条展开成多条（见 DICTS）
//!   `*.{字典名}`           —— 通配后缀字典：任意域，路径以此后缀结尾

use std::sync::LazyLock;

/// 去向（表的三个键）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Intent {
    /// 拦截：本地吞掉，回 204。
    Intercept,
    /// 下载：转交下载器；同时是建通道走竞速的域。
    Download,
    /// 缓存：进缓存机构。
    Cache,
}

/// 后缀字典：表项里 `.{名字}` 引用这里的一组后缀。写一条代表多条网址。
const DICTS: &[(&str, &[&str])] = &[
    ("asset", &["js", "mjs", "css", "woff", "woff2", "ttf", "otf"]),
    (
        "media",
        &["png", "jpg", "jpeg", "gif", "webp", "svg", "mp4", "webm", "mov"],
    ),
];

/// 三键表：键是去向，值是网址模式清单。一个域名只归一键，不再按路径分叉。
const TABLE: &[(Intent, &[&str])] = &[
    // 拦截：遥测端点，本地吞掉不转发。
    (
        Intent::Intercept,
        &[
            "collector.github.com",
            "alive.github.com",
            "ads.pixiv.net",
            "api.github.com/_private/browser/*",
        ],
    ),
    // 下载键：发布资产 / 对象存储 / 压缩包 / 图片 CDN——全部走竞速拨号。
    // 其中图片 CDN 是内容域，总机分诊时归缓存处理（见 is_media_cdn），不当下载端点转交。
    (
        Intent::Download,
        &[
            "codeload.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "user-images.githubusercontent.com",
            "private-user-images.githubusercontent.com",
            "media.githubusercontent.com",
        ],
    ),
    // 缓存：首页、worker 资产、图库全域、媒体/资产后缀。
    (
        Intent::Cache,
        &[
            "github.com/",
            "github.com/assets-cdn/worker/*",
            "viewscreen.githubusercontent.com/*.{asset}",
            "github.githubassets.com",
            "camo.githubusercontent.com",
            "avatars.githubusercontent.com",
            "raw.githubusercontent.com",
            "*.{media}",
        ],
    ),
];

/// 展开后缀字典后的表：启动时一次性展开，运行期只做匹配。
static EXPANDED: LazyLock<Vec<(Intent, Vec<String>)>> = LazyLock::new(|| {
    TABLE
        .iter()
        .map(|(intent, items)| {
            let mut out = Vec::new();
            for item in *items {
                if let (Some(open), Some(close)) = (item.find(".{"), item.find('}')) {
                    let name = &item[open + 2..close];
                    let dict = DICTS
                        .iter()
                        .find(|(n, _)| *n == name)
                        .map(|(_, s)| *s)
                        .unwrap_or(&[]);
                    for ext in dict {
                        out.push(format!("{}.{ext}", &item[..open]));
                    }
                } else {
                    out.push((*item).to_string());
                }
            }
            (*intent, out)
        })
        .collect()
});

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
    for (intent, pats) in EXPANDED.iter() {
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

/// 建通道分类用：该域是否在下载键里（下载域归竞速类）。
pub(crate) fn is_download_host(host: &str) -> bool {
    intent_of(host, "/") == Some(Intent::Download)
}

/// 图片 CDN：下载键里的内容域，总机分诊时按缓存处理、不当下载端点转交。
const MEDIA_CDN: &[&str] = &[
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "media.githubusercontent.com",
];

/// 该域是否为图片 CDN（下载键中的例外，走缓存而非下载转交）。
pub(crate) fn is_media_cdn(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    MEDIA_CDN.iter().any(|c| h == *c)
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
