//! 页面缓存：首页骨架落盘 7 天（keep/，键无会话号）；数据与整页 HTML 走内存 15 分钟（带身份标签）。
//! 闸门页/限流降级页拒存；仓库页零转换直出（防旧 JS 配新数据白屏）。
use super::BoxBody;
use crate::server::upstream::{self, Incoming};
use crate::util::{lock, LogFn};
use bytes::Bytes;
use http::{Method, StatusCode};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{LazyLock, Mutex, OnceLock};

/// 唯一缓存域：github.com。
const CACHE_HOST: &str = "github.com";

const PAGE_CACHE_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const WORKER_CHANNEL_CAP: usize = 64; // 任务筐上限，满则丢弃

/// 骨架保质期 7 天，超期交旧 + 后台重拉（SWR）。
const KEEP_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// 软导航片段上限 256KB，超限不收。
const HTML_FRAGMENT_MAX_BYTES: usize = 256 * 1024;

/// 文档导航判定：sec-fetch-dest=document；无该头按导航处理。
fn is_document_nav<B>(req: &hyper::Request<B>) -> bool {
    req.headers()
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .map(|d| d.eq_ignore_ascii_case("document"))
        .unwrap_or(true)
}

/// [诊断] 回退跳页判定：true = 数据内存缓存停读（全部回源取新数据），验证后改回 false 恢复。
const XHR_READ_DISABLED: bool = true;

/// 取侧桶选择：搜索页文档导航→"-p"，非文档导航按 Accept→"-j"/"-h"，其余文档导航→None（首页走 keep，仓库页回源）。
fn xhr_lookup_kind<B>(req: &hyper::Request<B>, accept: Option<&str>) -> Option<&'static str> {
    if is_search_page(req.uri().path()) && is_document_nav(req) {
        Some("-p")
    } else if !is_document_nav(req) {
        Some(xhr_kind_from_accept(accept))
    } else {
        None
    }
}

/// 首页：纯骨架，跨会话长寿命缓存。
fn is_home_path(path: &str) -> bool {
    path == "/" || path.is_empty()
}

/// 搜索页：整页 HTML 内嵌真实结果，按数据走内存 15 分钟 + 身份标签。
fn is_search_page(path: &str) -> bool {
    path == "/search"
}

/// XHR 数据正文：JSON、`+json` 家族、ndjson、纯文本。
fn is_xhr_body(ct_lower: &str) -> bool {
    ct_lower.starts_with("application/json")
        || ct_lower.starts_with("text/plain")
        || ct_lower.contains("+json")
        || ct_lower.contains("ndjson")
}

/// 落盘骨架路由：仅首页 HTML 进 keep（7 天），其余改道内存。
fn keep_route(path: &str, ct_lower: &str) -> bool {
    is_home_path(path) && !is_xhr_body(ct_lower)
}

/// 条目目录：keep/。
fn entry_dir(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("keep")
}

/// 任务自带目录：发送时取一次。
enum CacheMsg {
    Save {
        key: String,
        bytes: Bytes,
        hdrs: Vec<Vec<String>>,
    },
    /// 写操作后标过期 keep 快照（SWR）。
    Invalidate { host: String, path: String },
}

// ---------- 对外入口 ----------

/// 准入：github.com 的 GET 且非 no-cache。
fn cache_eligible<B>(req: &hyper::Request<B>, host: &str) -> bool {
    cache_eligible_rules(
        host,
        req.method(),
        req.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
    )
}

/// 准入规则纯函数形态，便于测试。
fn cache_eligible_rules(host: &str, method: &Method, cache_control: Option<&str>) -> bool {
    host == CACHE_HOST
        && *method == Method::GET
        && !cache_control
            .map(|c| c.contains("no-cache"))
            .unwrap_or(false)
}

/// 取路由：XHR 内存→首页 keep→未命中回源。
pub(super) fn cache_take<B>(
    log: &LogFn,
    req: &hyper::Request<B>,
    host: &str,
) -> Option<axum::response::Response<BoxBody>> {
    if !cache_eligible(req, host) {
        return None; // 直通场景走上游（准入已含 host+GET+no-cache 判定）
    }
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let cookies = all_cookies(req.headers());
    let cookies = cookies.as_deref();
    let enc = upstream::encoding_bucket(req);

    // ① XHR 内存命中（15 分钟，键含身份标签）：搜索页整页 "-p" / JSON "-j" / 片段 "-h" 三键互斥。
    //    [诊断] XHR_READ_DISABLED=true 时一律当未命中（回源取新数据），落入下方骨架/回源路径。
    let accept = req.headers().get("accept").and_then(|v| v.to_str().ok());
    if let Some(kind) = xhr_lookup_kind(req, accept) {
        let hit = if XHR_READ_DISABLED {
            None
        } else {
            xhr_take(&xhr_cache_key(req.uri(), host, cookies, enc, kind))
        };
        if let Some((status, hdrs, body)) = hit
        {
            if super::quiet::first_time("xhrhit", &path) {
                (log)(&format!(
                    "[缓存] XHR 回放 {path} ({kind} {})",
                    fmt_size(body.len())
                ));
            }
            return Some(response_from_strings(status, &hdrs, body, Some("xhr")));
        }
    }

    // ② keep 命中：仅首页纯骨架（键无会话号）；SWR 过期交旧 + 后台重拉。
    if !is_home_path(req.uri().path()) {
        return None; // 首页以外无磁盘骨架
    }
    let key = live_cache_key(req.uri(), host, "-html");
    let ((hdrs, body), swr_expired) = match load_disk_entry_reason(&key) {
            Ok(v) => v,
            Err(reason) => {
                // 有条目却被读侧拒绝：落日志。
                if reason != "无此条目" {
                    (log)(&format!("[缓存] 命中失败 {path} ({reason})"));
                }
                return None;
            }
        };
    let Some((hdrs, body)) = replay_fit_client(req, hdrs, body) else {
        (log)(&format!(
            "[缓存] 命中失败 {path} (客户端解不了存档编码且现解压失败)"
        ));
        return None;
    };
    // 命中留痕：写盘静默，小正文按字节显示。
    if super::quiet::first_time("cachehit", &path) {
        (log)(&format!("[缓存] 命中 {path} ({}) 本地", fmt_size(body.len())));
    }
    if swr_expired {
        (log)(&format!("[缓存] 页面快照过期, 交旧 + 后台重拉 {path}"));
        spawn_page_refetch(log, host, &key, &path, cookies);
    }
    Some(rebuild_cached_response(StatusCode::OK.as_u16(), &hdrs, body, Some("hit")))
}

/// 大小显示：小正文按字节。
fn fmt_size(len: usize) -> String {
    if len < 1024 {
        format!("{}B", len)
    } else {
        format!("{}KB", len / 1024)
    }
}

// ---------- 内部：XHR 15 分钟内存缓存 ----------

struct XhrEntry {
    expires: std::time::Instant,
    status: u16,
    hdrs: Vec<Vec<String>>,
    body: Bytes,
}

static XHR_CACHE: LazyLock<Mutex<HashMap<String, XhrEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static XHR_BYTES: AtomicU64 = AtomicU64::new(0);
const XHR_TTL: std::time::Duration = std::time::Duration::from_secs(15 * 60);
const XHR_CACHE_MAX_BYTES: u64 = 5 * 1024 * 1024;

/// 表示档：按 Accept 选 "-j"/"-h"，存侧按实际 Content-Type、取侧预测，预测不中只 miss。
fn xhr_kind_from_accept(accept: Option<&str>) -> &'static str {
    match accept {
        Some(a) if a.to_ascii_lowercase().contains("html") => "-h",
        _ => "-j",
    }
}

fn xhr_cache_key(
    uri: &http::Uri,
    host: &str,
    cookies: Option<&str>,
    enc: &str,
    kind: &str,
) -> String {
    let path = uri.path();
    let q = uri
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let cookie_tag = session_fingerprint(cookies);
    let enc_tag = match enc {
        "br" => "-br",
        "gzip" => "-gz",
        _ => "-id",
    };
    format!("GET {host}{path}{q}{cookie_tag}{enc_tag}{kind}")
}

/// XHR 回放：未过期返回 (状态, 头, 体)，过期惰性删除。
fn xhr_take(key: &str) -> Option<(u16, Vec<Vec<String>>, Bytes)> {
    let mut map = lock(&XHR_CACHE);
    let now = std::time::Instant::now();
    match map.get(key) {
        Some(e) if e.expires > now => Some((e.status, e.hdrs.clone(), e.body.clone())),
        Some(_) => {
            let gone = map.remove(key).expect("刚判定存在");
            XHR_BYTES.fetch_sub(gone.body.len() as u64, Ordering::Relaxed);
            None
        }
        None => None,
    }
}

/// XHR 入库：15 分钟 TTL，总量 5MB，按最早过期先淘汰。
fn xhr_store(key: &str, status: u16, hdrs: Vec<Vec<String>>, body: Bytes) {
    let expires = std::time::Instant::now() + XHR_TTL;
    let mut map = lock(&XHR_CACHE);
    xhr_sweep_expired(&mut map); // 顺带清扫过期条目
    if let Some(old) = map.remove(key) {
        XHR_BYTES.fetch_sub(old.body.len() as u64, Ordering::Relaxed);
    }
    XHR_BYTES.fetch_add(body.len() as u64, Ordering::Relaxed);
    map.insert(
        key.to_string(),
        XhrEntry { expires, status, hdrs, body },
    );
    // 总量护栏：按最早过期先删。
    while XHR_BYTES.load(Ordering::Relaxed) > XHR_CACHE_MAX_BYTES && map.len() > 1 {
        let Some(victim) = map
            .iter()
            .min_by_key(|(_, e)| e.expires)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        if victim == key {
            break; // 刚入库的不自删
        }
        if let Some(gone) = map.remove(&victim) {
            XHR_BYTES.fetch_sub(gone.body.len() as u64, Ordering::Relaxed);
        }
    }
}

/// 过期条目清扫（store 时顺带）。
fn xhr_sweep_expired(map: &mut HashMap<String, XhrEntry>) {
    let now = std::time::Instant::now();
    let gone: Vec<String> = map
        .iter()
        .filter(|(_, e)| e.expires <= now)
        .map(|(k, _)| k.clone())
        .collect();
    for k in gone {
        if let Some(e) = map.remove(&k) {
            XHR_BYTES.fetch_sub(e.body.len() as u64, Ordering::Relaxed);
        }
    }
}

/// 存路由：可缓存收集体后投递 Save（主路径零磁盘等待）。
pub(super) async fn cache_put(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
    resp: axum::response::Response<BoxBody>,
) -> axum::response::Response<BoxBody> {
    // ① 页面缓存准入。
    if !cache_eligible(req, host) {
        return resp;
    }
    // 只缓存 200。
    if resp.status() != StatusCode::OK {
        return resp;
    }
    let cookies = all_cookies(req.headers());
    let cookies = cookies.as_deref();
    let path = req.uri().path();
    let search_page = is_search_page(path);
    // 分类以实际 Content-Type 为准。
    let ct_lower = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();

    let doc_nav = is_document_nav(req);
    // 搜索页整页 HTML → "-p" 内存桶。
    let search_full_html =
        search_page && doc_nav && ct_lower.starts_with("text/html");
    // 软导航 HTML 片段 → 15 分钟内存缓存。
    let soft_html = !doc_nav && ct_lower.starts_with("text/html");

    // ② keep 骨架：仅首页 HTML，7 天跨会话。
    if keep_route(path, &ct_lower) && !soft_html {
        // 编码档按响应实际编码定。
        return collect_and_submit_keep(log, req.uri(), host, resp).await;
    }

    // ③ XHR 内存缓存：搜索页整页 + 数据正文 + 软导航片段 15 分钟。
    if is_xhr_body(&ct_lower) || soft_html || search_full_html {
        let (mut parts, body) = resp.into_parts();
        let bytes = match collect_with_peek(&mut parts, body).await {
            Ok(b) => b,
            Err(_) => {
                return hyper::Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(upstream::full_body(Bytes::from_static(b"xhr collect failed")))
                    .unwrap();
            }
        };
        // 带 <html 根或超限 = 整页，不收。
        if soft_html {
            let enc = parts
                .headers
                .get("content-encoding")
                .and_then(|v| v.to_str().ok())
                .map(body_encoding)
                .unwrap_or("identity");
            if !is_html_fragment(&ct_lower, &bytes, enc) {
                return hyper::Response::from_parts(parts, upstream::full_body(bytes));
            }
        }
        // Set-Cookie 只从缓存元数据剔除，响应原样给浏览器。
        let cache_hdrs: Vec<Vec<String>> = super::snapshot_headers(&parts.headers, &[]);
        // 按响应实际编码分桶。
        let enc = response_encoding(&parts.headers);
        // 三键互斥："-p" 整页 / "-h" 片段 / "-j" 数据。
        let kind = if search_full_html {
            "-p"
        } else if ct_lower.starts_with("text/html") {
            "-h"
        } else {
            "-j"
        };
        let key = xhr_cache_key(req.uri(), host, cookies, enc, kind);
        // 闸门/限流错误与限流降级页拒存，响应照常交回。
        let reject_reason = if xhr_should_reject(&bytes, enc) {
            Some("闸门/限流错误")
        } else if search_full_html && is_search_skeleton(&key, &bytes, enc) {
            Some("限流骨架")
        } else {
            None
        };
        if let Some(reason) = reject_reason {
            if search_full_html {
                (log)(&format!("[缓存] 搜索页拒存 {path} ({reason})"));
            } else {
                (log)(&format!("[缓存] XHR 拒存 {path} ({reason})"));
            }
        } else {
            xhr_store(&key, parts.status.as_u16(), cache_hdrs, bytes.clone());
            if super::quiet::first_time("xhrstore", path) {
                (log)(&format!(
                    "[缓存] {} 入库 {path} ({} {kind}) 15 分钟",
                    if search_full_html { "搜索页" } else { "XHR" },
                    fmt_size(bytes.len())
                ));
            }
        }
        return hyper::Response::from_parts(parts, upstream::full_body(bytes));
    }

    resp // 其余 Content-Type（图片/二进制等）透传不入
}

// ---------- 内部：管家线程 ----------

struct CacheTask {
    dir: std::path::PathBuf,
    msg: CacheMsg,
}

static WORKER_SENDER: OnceLock<mpsc::SyncSender<CacheTask>> = OnceLock::new();

/// 向管家投递任务；筐满/管家不可用 = 丢弃并打日志。
fn worker_send(msg: CacheMsg, log: &LogFn) -> bool {
    let msg = CacheTask {
        dir: page_cache_dir(),
        msg,
    };
    let tx = WORKER_SENDER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<CacheTask>(WORKER_CHANNEL_CAP);
        let log = log.clone();
        let _ = std::thread::Builder::new()
            .name("page-cache-worker".into())
            .spawn(move || worker_loop(log, rx));
        tx
    });
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(e) => {
            (log)(&format!("[缓存] 任务筐投递失败({e})，本次丢弃"));
            false
        }
    }
}

/// 管家循环：串行消费任务筐，每条消息独立 panic 护栏。
fn worker_loop(log: LogFn, rx: mpsc::Receiver<CacheTask>) {
    while let Ok(task) = rx.recv() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = &task.dir;
            match task.msg {
                CacheMsg::Save { key, bytes, hdrs } => {
                    if let Err(e) = persist_page_entry_blocking(dir, &key, &bytes, &hdrs) {
                        (log)(&format!("[缓存] 后台写盘失败({e})，{key} 本次不缓存"));
                    }
                }
                CacheMsg::Invalidate { host, path } => {
                    let k = invalidate_prefix_blocking(dir, &host, &path);
                    if k > 0 {
                        (log)(&format!(
                            "[缓存] 写后失效 {host}{path} (keep 快照标过期 {k})"
                        ));
                    }
                }
            }
        }));
    }
}

/// 由 (status, 头, 体) 重建命中响应；tag=Some 时打 x-gitport-cache 标。
fn rebuild_cached_response(
    status: u16,
    headers: &[(hyper::header::HeaderName, hyper::header::HeaderValue)],
    body: Bytes,
    tag: Option<&str>,
) -> axum::response::Response<BoxBody> {
    let mut hdrmap = hyper::HeaderMap::new();
    for (k, v) in headers {
        hdrmap.insert(k.clone(), v.clone());
    }
    let mut resp = hyper::Response::builder()
        .status(status)
        .body(upstream::full_body(body))
        .unwrap();
    *resp.headers_mut() = hdrmap;
    if let Some(tag) = tag {
        resp.headers_mut().insert(
            "x-gitport-cache",
            hyper::header::HeaderValue::from_str(tag).unwrap(),
        );
    }
    resp
}

/// 由 (status, 字符串头对, 体) 重建响应：坏头对跳过。tag 语义同上。
/// XHR 内存命中与 shard 分段回放共用；字符串头对是缓存元数据的落盘/内存格式。
pub(super) fn response_from_strings(
    status: u16,
    hdrs: &[Vec<String>],
    body: Bytes,
    tag: Option<&str>,
) -> axum::response::Response<BoxBody> {
    let pairs: Vec<_> = hdrs
        .iter()
        .filter_map(|pair| {
            Some((
                hyper::header::HeaderName::from_bytes(pair[0].as_bytes()).ok()?,
                hyper::header::HeaderValue::from_str(&pair[1]).ok()?,
            ))
        })
        .collect();
    rebuild_cached_response(status, &pairs, body, tag)
}

/// 回放适配：客户端解得压缩就原样回放，解不了现解压交明文；解压失败当 miss。
fn replay_fit_client<B>(
    req: &hyper::Request<B>,
    mut hdrs: Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>,
    body: Bytes,
) -> Option<(Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>, Bytes)> {
    let stored_enc = hdrs
        .iter()
        .find(|(k, _)| k.as_str() == "content-encoding")
        .and_then(|(_, v)| v.to_str().ok())
        .map(body_encoding)
        .unwrap_or("identity");
    let client_ok = match stored_enc {
        "identity" => true,
        "gzip" => upstream::accepts_gzip(req),
        "br" => upstream::accepts_brotli(req),
        _ => false,
    };
    if client_ok {
        return Some((hdrs, body));
    }
    let plain = super::defuse::decompress_partial(&body, stored_enc, PAGE_CACHE_MAX_BODY_BYTES);
    if plain.is_empty() && !body.is_empty() {
        return None; // 解压失败，宁回源不塞解不开的体
    }
    hdrs.retain(|(k, _)| {
        k.as_str() != "content-encoding" && k.as_str() != "content-length"
    });
    Some((hdrs, Bytes::from(plain)))
}

// ---------- 内部：目录与 ACL ----------

/// 测试用目录覆盖，生产构建不存在。
#[cfg(test)]
static CACHE_DIR_OVERRIDE: std::sync::Mutex<Option<std::path::PathBuf>> =
    std::sync::Mutex::new(None);

pub(super) fn page_cache_dir() -> std::path::PathBuf {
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

static CACHE_ACL_APPLIED: OnceLock<()> = OnceLock::new();

/// 确保 .cache 存在，首次套 ACL。
fn ensure_cache_dir_with_acl(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    if CACHE_ACL_APPLIED.set(()).is_ok() {
        let _ = crate::winsec::restrict_dir_to_current_user(&dir.to_string_lossy());
    }
    true
}

/// Cookie 按出现序全拼（h2 会拆多行）。
fn all_cookies(hdrs: &hyper::HeaderMap) -> Option<String> {
    let mut joined = String::new();
    for v in hdrs.get_all("cookie") {
        let Ok(s) = v.to_str() else { continue };
        if !joined.is_empty() {
            joined.push_str("; ");
        }
        joined.push_str(s);
    }
    (!joined.is_empty()).then_some(joined)
}

/// 登录态 cookie 值，有值 = 已登录。
fn session_value(cookies: Option<&str>) -> Option<&str> {
    cookies?.split(';').map(str::trim).find_map(|kv| {
        kv.strip_prefix("user_session=")
            .or_else(|| kv.strip_prefix("__Host-user_session_same_site="))
    })
}

/// 身份标签：未登录 -cloggedout，登录 = 会话号摘要。
fn session_fingerprint(cookies: Option<&str>) -> String {
    match session_value(cookies) {
        Some(sess) => format!("-cs{}", crate::util::stable_hash16(sess)),
        None => "-cloggedout".into(),
    }
}

/// keep 骨架键 = 方法 + host + 路径查询 + 变体；编码不分桶，回放按客户端解压能力适配。
fn live_cache_key(uri: &http::Uri, host: &str, variant: &str) -> String {
    format!("{}{variant}-k", page_cache_key(uri, host))
}

fn page_cache_key(uri: &http::Uri, host: &str) -> String {
    let path = uri.path();
    let q = uri
        .query()
        .map(|q| normalize_query(uri.path(), q))
        .unwrap_or_default();
    format!("GET {host}{path}{q}")
}

/// /search 查询串归一化：补 p=1 + 参数排序；其他路径原样。
fn normalize_query(path: &str, q: &str) -> String {
    if path != "/search" {
        return format!("?{q}");
    }
    let mut pairs: Vec<&str> = q.split('&').filter(|s| !s.is_empty()).collect();
    pairs.retain(|s| *s != "p=1");
    // 补 p=1 让两种写法同键。
    if !pairs.iter().any(|s| s.starts_with("p=")) {
        pairs.push("p=1");
    }
    pairs.sort_unstable();
    format!("?{}", pairs.join("&"))
}

/// 正文压缩编码：gzip/br，其余 identity。
fn body_encoding(v: &str) -> &'static str {
    let t = v.trim();
    if t.eq_ignore_ascii_case("gzip") {
        "gzip"
    } else if t.eq_ignore_ascii_case("br") {
        "br"
    } else {
        "identity"
    }
}

/// 从响应头读实际编码，供缓存键分桶。
fn response_encoding(headers: &http::HeaderMap) -> &'static str {
    headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(body_encoding)
        .unwrap_or("identity")
}

/// 解压后取前 8KB 转小写。
fn plain_prefix(bytes: &[u8], enc: &str) -> String {
    let plain = super::defuse::decompress_partial(bytes, enc, 8192);
    String::from_utf8_lossy(&plain).to_lowercase()
}

/// 限流降级骨架（缺 embeddedData）拒存。
fn is_search_skeleton(key: &str, bytes: &[u8], enc: &str) -> bool {
    if !key.contains("/search?") {
        return false;
    }
    if key.contains("-json-") {
        return false; // 骨架判定只对 HTML 生效
    }
    let plain = super::defuse::decompress_partial(bytes, enc, PAGE_CACHE_MAX_BODY_BYTES);
    let text = String::from_utf8_lossy(&plain);
    !text.contains("react-app.embeddedData")
}

/// 软导航片段判定：text/html、无 <html 根、≤256KB。
fn is_html_fragment(ct_lower: &str, bytes: &[u8], enc: &str) -> bool {
    if !ct_lower.starts_with("text/html") || bytes.len() > HTML_FRAGMENT_MAX_BYTES {
        return false;
    }
    let p = plain_prefix(bytes, enc);
    !p.contains("<html") && !p.contains("<!doctype")
}

/// HTML 完整性：末 2KB 有 </html>，读写两侧都查。
fn html_complete(bytes: &[u8], enc: &str) -> bool {
    let full = super::defuse::decompress_partial(bytes, enc, 32 << 20);
    full.len() >= 7
        && full[full.len().saturating_sub(2048)..]
            .windows(7)
            .any(|w| w == b"</html>")
}

/// 闸门页标记：GitHub 拿这些页顶替你请求的 URL 回 200，存下会一直显示。
const GATE_MARKERS: &[&str] = &[
    "verify your two-factor authentication",
    "one-time verification of your recently configured 2fa",
    "two_factor_verification",
    "sessions/verified-device",
    "confirm your password",
    "your account has been suspended",
    "you have exceeded a secondary rate limit",
];

fn is_gate_page(plain: &str) -> bool {
    GATE_MARKERS.iter().any(|m| plain.contains(m))
}

/// XHR 入库门检：闸门/限流错误拒存，普通 error 字段照存。
fn xhr_should_reject(bytes: &[u8], enc: &str) -> bool {
    let plain = String::from_utf8_lossy(&super::defuse::decompress_partial(bytes, enc, 64 << 10))
        .to_ascii_lowercase();
    is_gate_page(&plain)
        || plain.contains("\"rate_limited\"")
        || plain.contains("secondary rate limit")
}

/// 磁盘条目反序列化形态：规范化响应头 + 压缩体（状态码恒 200，decode 已把关）。
type DiskEntry = (
    Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>,
    Bytes,
);

/// 读单文件条目，损坏/截断/非 200 即 miss；仅测试使用。
#[cfg(test)]
fn load_disk_entry(key: &str) -> Option<DiskEntry> {
    load_disk_entry_reason(key).ok().map(|(e, _)| e)
}

/// 带拒绝原因的读取；第二个元素 = 骨架是否过期（SWR 触发）。
fn load_disk_entry_reason(key: &str) -> Result<(DiskEntry, bool), &'static str> {
    let path = entry_dir(&page_cache_dir()).join(crate::util::stable_hash16(key));
    let raw = std::fs::read(&path).map_err(|_| "无此条目")?;
    // SWR：过期骨架交旧 + 后台重拉。
    let mut swr_expired = false;
    if key.ends_with("-k") {
        let age = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(u64::MAX); // 取不到间隔按过期处理
        swr_expired = age > KEEP_MAX_AGE_MS;
    }
    let entry = super::entry::decode(&raw, key)?;
    let enc = entry
        .headers
        .iter()
        .find(|(k, _)| k.as_str() == "content-encoding")
        .and_then(|(_, v)| v.to_str().ok())
        .map(body_encoding)
        .unwrap_or("identity");
    let body = entry.body;
    let p = plain_prefix(&body, enc);
    if is_gate_page(&p) {
        return Err("闸门页"); // 当作 miss
    }
    // 截断页删文件自愈。
    if key.ends_with("-k")
        && entry.headers.iter().any(|(k, v)| {
            k.as_str() == "content-type"
                && v.to_str()
                    .map(|v| v.starts_with("text/html"))
                    .unwrap_or(false)
        })
        && !html_complete(&body, enc)
    {
        let _ = std::fs::remove_file(&path);
        return Err("骨架条目截断(无</html>)");
    }
    Ok(((entry.headers, body), swr_expired))
}

// ---------- 页面快照 SWR（过期交旧 + 后台重拉） ----------

/// 页面快照后台重拉去重：同键同时只跑一个。
static PAGE_REFRESHING: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn page_refresh_done(key: &str) {
    let g = PAGE_REFRESHING.get_or_init(|| Mutex::new(HashSet::new()));
    lock(g).remove(key);
}

/// 重拉重试间歇：留一行原因，60s 后再来，旧壳继续服务。
async fn refetch_pause(log: &LogFn, attempt: u32, why: String) {
    (log)(&format!("[缓存] 页面重拉第 {attempt} 次{why}, 60s 后再试, 旧壳继续"));
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
}

/// 过期快照后台重拉：200+完整才覆盖，失败 60s 再试。
fn spawn_page_refetch(log: &LogFn, host: &str, key: &str, path_q: &str, cookie: Option<&str>) {
    let g = PAGE_REFRESHING.get_or_init(|| Mutex::new(HashSet::new()));
    if !lock(g).insert(key.to_string()) {
        return; // 同键在途去重
    }
    let host = host.to_string();
    let key = key.to_string();
    let path_q = path_q.to_string();
    let cookie = cookie.map(str::to_string);
    let log = log.clone();
    tokio::spawn(async move {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            // ① 通道：池内现成通道，没有就拨。
            let (up, _) = match crate::pool::get_or_build(&host, &log).await {
                Ok(v) => v,
                Err(e) => {
                    refetch_pause(&log, attempt, format!("拨号失败({e})")).await;
                    continue;
                }
            };
            // ② 请求：带 cookie + 固定协商 gzip（GitHub 对 br 只回明文，
            //    gzip 是它实际能给的最优档；单条目键下存取同源）。
            let mut b = hyper::Request::builder()
                .uri(format!("https://{host}{path_q}"))
                .header("accept", "text/html, */*")
                .header("user-agent", upstream::BROWSER_UA)
                .header("accept-encoding", "gzip");
            if let Some(c) = &cookie {
                b = b.header("cookie", c);
            }
            let req = match b.body(upstream::empty_body()) {
                Ok(r) => r,
                Err(e) => {
                    (log)(&format!("[缓存] 页面重拉请求构造失败({e}), 放弃重拉"));
                    page_refresh_done(&key);
                    return;
                }
            };
            let resp = match upstream::h2_send(&up, &req, &None::<Bytes>).await {
                Ok(r) => r,
                Err(e) => {
                    refetch_pause(&log, attempt, format!("失败({e})")).await;
                    continue;
                }
            };
            let st = resp.status();
            if st != http::StatusCode::OK {
                // 404/410 = 上游页面不存在，删快照。
                if st == http::StatusCode::NOT_FOUND || st == http::StatusCode::GONE {
                    let _ = std::fs::remove_file(
                        entry_dir(&page_cache_dir()).join(crate::util::stable_hash16(&key)),
                    );
                    (log)(&format!(
                        "[缓存] 页面重拉确认上游 {st}(页面已不存在), 删除快照, 下次访问直连见真实 404"
                    ));
                    page_refresh_done(&key);
                    return;
                }
                refetch_pause(&log, attempt, format!("非 200({})", st.as_u16())).await;
                continue;
            }
            let (parts, body) = resp.into_parts();
            let hdrs: Vec<Vec<String>> = super::snapshot_headers(&parts.headers, &[]);
            let collected = match http_body_util::BodyExt::collect(body).await {
                Ok(c) => c,
                Err(e) => {
                    refetch_pause(&log, attempt, format!("收体失败({e})")).await;
                    continue;
                }
            };
            let bytes = collected.to_bytes();
            // ③ 门检：与正常写入共用同一套。键已与编码无关，存取天然同键。
            //    明文骨架不收（与存侧守门一致），GitHub 偶发裸体时 60s 后再试。
            let enc = response_encoding(&parts.headers);
            if enc == "identity" {
                refetch_pause(&log, attempt, "拿到明文裸体, 不收".to_string()).await;
                continue;
            }
            if let Some(why) = skeleton_reject_reason(&bytes, enc, &parts.headers) {
                refetch_pause(&log, attempt, format!("门检不过({why})")).await;
                continue;
            }
            // ④ 覆盖入库，mtime 复新。
            match write_entry_file(&page_cache_dir(), &key, &bytes, &hdrs) {
                Ok(_) => (log)(&format!(
                    "[缓存] 页面重拉完成, 快照已更新 (尝试 {attempt} 次)"
                )),
                Err(e) => (log)(&format!("[缓存] 页面重拉落盘失败({e}), 旧壳继续")),
            }
            page_refresh_done(&key);
            return;
        }
    });
}

/// 测试专用：绕开准入直读磁盘。
#[cfg(test)]
fn page_cache_get(key: &str) -> Option<axum::response::Response<BoxBody>> {
    let (hdrs, body) = load_disk_entry(key)?;
    Some(rebuild_cached_response(StatusCode::OK.as_u16(), &hdrs, body, Some("hit")))
}

// ---------- 内部：容量管理 ----------

/// 清掉过期 keep（mtime 超过 7 天）；未过期的不动。写 keep 时顺带跑，免旧文件长期堆积。
fn sweep_expired_keep(dir: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(entry_dir(dir)) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for e in rd.flatten() {
        let meta = match e.metadata() {
            Ok(m) if m.is_file() => m,
            _ => continue,
        };
        let expired = meta
            .modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d.as_millis() as u64 > KEEP_MAX_AGE_MS)
            .unwrap_or(false);
        if expired {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// 条目落盘：原子覆盖（fsx::write_atomic：唯一名 tmp + rename，断电不留半截）。
fn write_entry_file(
    dir: &std::path::Path,
    key: &str,
    body: &[u8],
    hdrs: &[Vec<String>],
) -> Result<(), String> {
    let buf = super::entry::encode(key, hdrs, body);
    // 写前顺带清过期 keep（7 天 mtime），免旧文件堆积。
    sweep_expired_keep(dir);
    let pages = entry_dir(dir);
    std::fs::create_dir_all(&pages).map_err(|e| e.to_string())?;
    crate::fsx::write_atomic(&pages.join(crate::util::stable_hash16(key)), &buf)
        .map_err(|e| e.to_string())
}

/// 页面缓存落盘统一入口（全量格式）。
fn persist_page_entry_blocking(
    dir: &std::path::Path,
    key: &str,
    bytes: &[u8],
    hdrs: &[Vec<String>],
) -> Result<(), String> {
    if !ensure_cache_dir_with_acl(dir) {
        return Err("缓存目录创建失败".to_string());
    }
    write_entry_file(dir, key, bytes, hdrs)
}

/// no-store 不落盘；private 不拒（已按会话分钥匙）。
fn resp_no_store(headers: &http::HeaderMap) -> bool {
    headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("no-store"))
}

/// 骨架入库门检（写入与重拉共用）：Some=拒存原因。
fn skeleton_reject_reason(
    bytes: &[u8],
    enc: &str,
    headers: &http::HeaderMap,
) -> Option<&'static str> {
    if bytes.len() > PAGE_CACHE_MAX_BODY_BYTES {
        return Some("超 2MB 上限");
    }
    if resp_no_store(headers) {
        return Some("no-store");
    }
    if !html_complete(bytes, enc) {
        return Some("HTML 不完整");
    }
    let plain = plain_prefix(bytes, enc);
    if is_gate_page(&plain) {
        return Some("闸门页");
    }
    None
}

/// 嗅探帧拼回收体：PeekRaw 前缀 + 完整收体，一次收齐为交付字节；收体失败回 Err。
async fn collect_with_peek(parts: &mut http::response::Parts, body: BoxBody) -> Result<Bytes, ()> {
    let mut peek: Vec<u8> = Vec::new();
    if let Some(p) = parts.extensions.remove::<super::PeekRaw>() {
        for b in p.0 {
            peek.extend_from_slice(&b);
        }
    }
    let collected = http_body_util::BodyExt::collect(body)
        .await
        .map_err(|_| ())?
        .to_bytes();
    Ok(if peek.is_empty() {
        collected
    } else {
        let mut full = Vec::with_capacity(peek.len() + collected.len());
        full.extend_from_slice(&peek);
        full.extend_from_slice(&collected);
        Bytes::from(full)
    })
}

/// keep 骨架收集体：门检后投递 Save，响应原样交回浏览器。
async fn collect_and_submit_keep(
    log: &LogFn,
    uri: &http::Uri,
    host: &str,
    resp: axum::response::Response<BoxBody>,
) -> axum::response::Response<BoxBody> {
    let (mut parts, body) = resp.into_parts();
    let ct = parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ct.starts_with("text/html") {
        // keep 只收 HTML 骨架。
        return hyper::Response::from_parts(parts, body);
    }
    // 嗅探读走的前几帧要拼回，否则半页。
    let bytes = match collect_with_peek(&mut parts, body).await {
        Ok(b) => b,
        Err(_) => {
            // 收集失败回 502。
            return hyper::Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(upstream::full_body(Bytes::from_static(
                    b"page collect failed",
                )))
                .unwrap();
        }
    };
    // 门检需先解压。
    let enc = response_encoding(&parts.headers);
    // 明文骨架不收（占盘拖带宽），压缩壳才是要存的。
    if enc == "identity" {
        return hyper::Response::from_parts(parts, upstream::full_body(bytes));
    }
    let key = live_cache_key(uri, host, "-html");
    // Set-Cookie 只从缓存元数据剔除。
    let cache_hdrs: Vec<Vec<String>> = super::snapshot_headers(&parts.headers, &[]);
    // 门检与重拉共用同一套。
    if skeleton_reject_reason(&bytes, enc, &parts.headers).is_none() {
        worker_send(
            CacheMsg::Save {
                key: key.to_string(),
                bytes: bytes.clone(), // Bytes 浅克隆，跨线程零拷贝
                hdrs: cache_hdrs,
            },
            log,
        );
    }
    hyper::Response::from_parts(parts, upstream::full_body(bytes))
}

/// keep 条目改标过期：mtime 拨到保质期外；set_times 无需额外状态。
fn mark_entry_expired(p: &std::path::Path) {
    let Ok(f) = std::fs::OpenOptions::new().write(true).open(p) else {
        return; // 文件已不在
    };
    let past =
        std::time::SystemTime::now() - std::time::Duration::from_millis(KEEP_MAX_AGE_MS + 60_000);
    let _ = f.set_times(std::fs::FileTimes::new().set_modified(past));
}

/// 写后失效：前缀匹配 + 父路径（至少两级）；返回标记数。
fn invalidate_prefix_blocking(dir: &std::path::Path, host: &str, path: &str) -> usize {
    let mut prefixes = vec![format!("GET {host}{path}")];
    if let Some(i) = path.rfind('/') {
        let parent = &path[..i];
        if parent.matches('/').count() >= 2 {
            prefixes.push(format!("GET {host}{parent}"));
        }
    }
    let mut marked = 0usize;
    // keep 快照只标过期不删，走 SWR 交旧 + 重拉。
    let Ok(rd) = std::fs::read_dir(dir.join("keep")) else {
        return 0;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Some(key) = super::entry::read_key(&p) else {
            continue;
        };
        if !prefixes.iter().any(|pre| key.starts_with(pre)) {
            continue;
        }
        mark_entry_expired(&p);
        marked += 1;
    }
    marked
}

/// 写后失效入口：只投消息。
pub(super) fn invalidate_after_write(log: &LogFn, host: &str, path: &str) {
    worker_send(
        CacheMsg::Invalidate {
            host: host.to_string(),
            path: path.to_string(),
        },
        log,
    );
}

/// 清空缓存（测试专用）。
#[cfg(test)]
fn page_cache_clear() {
    lock(&XHR_CACHE).clear();
    XHR_BYTES.store(0, Ordering::Relaxed);
    let dir = page_cache_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}


// ========== 库存层（原 store.rs）：磁盘夹层 + 后台拉取合并 ==========
pub mod store {
use crate::fsx;
use crate::server::mitm::entry;
use crate::util::lock;
use bytes::Bytes;
use std::collections::HashMap;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
#[cfg(test)]
use std::time::Duration;
use std::time::SystemTime;

/// 库存总量上限；越界后清到留 1/8 余量，免得每写一条就触发一次清点。
const STORE_CAP_BYTES: u64 = 256 * 1024 * 1024;

#[cfg(test)]
pub(crate) static STORE_CAP_OVERRIDE: AtomicU64 = AtomicU64::new(0);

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
pub(crate) static STORE_DIR_OVERRIDE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// 分文件夹：资产（githubassets 的 js/css/font）一个夹层，图片/头像等另一个夹层。
fn dir_for(host: &str) -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = STORE_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return d;
    }
    let shelf = if host == "github.githubassets.com" {
        "assets"
    } else {
        "images"
    };
    super::page_cache_dir().join(shelf)
}

static ACL_DONE: LazyLock<Mutex<std::collections::HashSet<String>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashSet::new()));

fn ensure_dir(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let key = dir.to_string_lossy().to_string();
    if lock(&ACL_DONE).insert(key) {
        let _ = crate::winsec::restrict_dir_to_current_user(&dir.to_string_lossy());
    }
    true
}

/// 库存域分类：GithubAssets 走分片器内部（Range 分片拉取），Content 由总机直答（单 GET）。
pub(crate) enum Kind {
    GithubAssets,
    Content,
}

pub(crate) fn kind(host: &str) -> Option<Kind> {
    match host {
        "github.githubassets.com" => Some(Kind::GithubAssets),
        "camo.githubusercontent.com"
        | "avatars.githubusercontent.com"
        | "user-images.githubusercontent.com"
        | "private-user-images.githubusercontent.com"
        | "raw.githubusercontent.com" => Some(Kind::Content),
        _ => None,
    }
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
pub(crate) fn is_expired(host: &str, at_ms: u64, now_ms: u64) -> bool {
    at_ms != 0 && now_ms.saturating_sub(at_ms) > ttl_ms(host)
}

/// 单条入库上限：大件不收，照旧直连流式。
const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;

/// 出生戳伪头：入库时写进条目元数据，命中读出判 TTL 后剥离，不回给浏览器。
pub(crate) const STORED_AT: &str = "x-gitport-stored";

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
pub(crate) fn take(url: &str) -> Option<Cached> {
    // TTL：host 先行（目录按它分夹层），出生戳在条目头里，判完剥离。
    let host = url
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let dir = dir_for(&host);
    let path = dir.join(crate::util::stable_hash16(url));
    let raw = std::fs::read(&path).ok()?;
    let e = match entry::decode(&raw, url) {
        Ok(e) => e,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return None;
        }
    };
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
    let now_ms = crate::util::now_ms();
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
pub(crate) fn put(url: &str, host: &str, status: u16, hdrs: &[Vec<String>], body: &[u8]) {
    let assets = host == "github.githubassets.com";
    if status != 200 {
        return;
    }
    // 资产夹层：单条 8MB 上限 + 内容门；图片夹层：不设上限。
    if assets && (body.len() > MAX_ENTRY_BYTES || !storeable_hdrs(host, hdrs)) {
        return;
    }
    let dir = dir_for(host);
    if !ensure_dir(&dir) {
        return;
    }
    // 出生戳写进条目元数据（take 判 TTL 后剥离）。
    let mut hdrs: Vec<Vec<String>> = hdrs.to_vec();
    hdrs.push(vec![STORED_AT.to_string(), crate::util::now_ms().to_string()]);
    let path = dir.join(crate::util::stable_hash16(url));
    let pre = total_of(&dir);
    let existed = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let buf = entry::encode(url, &hdrs, body);
    if fsx::write_atomic(&path, &buf).is_err() {
        return;
    }
    set_total(&dir, pre.saturating_sub(existed) + buf.len() as u64);
    if assets {
        evict_if_over(&dir);
    } else {
        sweep_expired(&dir);
    }
}

/// 图片夹层只按时间删：写入时顺手清一遍过了保鲜期的条目（各条按自己 host 的保鲜期）。
fn sweep_expired(dir: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let now = crate::util::now_ms();
    for e in rd.flatten() {
        let p = e.path();
        let Some((url, at)) = head_of(&p) else {
            continue;
        };
        let host = url
            .parse::<http::Uri>()
            .ok()
            .and_then(|u| u.host().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();
        if is_expired(&host, at, now) {
            let _ = std::fs::remove_file(&p);
        }
    }
}

/// 轻读条目头（4B 长度 + json 元数据），取 (URL, 出生戳)；坏头跳过不删。
fn head_of(path: &std::path::Path) -> Option<(String, u64)> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf).ok()?;
    let hlen = u32::from_be_bytes(len_buf) as usize;
    if hlen == 0 || hlen > 64 * 1024 {
        return None;
    }
    let mut hb = vec![0u8; hlen];
    f.read_exact(&mut hb).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&hb).ok()?;
    let url = v.get("key")?.as_str()?.to_string();
    let arr = v.get("headers")?.as_array()?;
    for pair in arr {
        if pair.get(0)?.as_str()? == STORED_AT {
            return Some((url, pair.get(1)?.as_str()?.parse().ok()?));
        }
    }
    None
}

// ---------- 在途合并：同 URL 并发等一份 ----------

type PendingTx = tokio::sync::watch::Sender<Option<Result<Cached, String>>>;

static PENDING: LazyLock<Mutex<HashMap<String, PendingTx>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 在途合并原子原语：同 URL 有任务 = Joined（订阅）；没有 = Started（登记，调用方派任务）。
/// 单锁内完成查+登，杜绝两请求同时 miss 各自派任务。
pub(crate) enum Begin {
    Joined(tokio::sync::watch::Receiver<Option<Result<Cached, String>>>),
    Started(tokio::sync::watch::Receiver<Option<Result<Cached, String>>>),
}

pub(crate) fn begin(url: &str) -> Begin {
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
pub(crate) fn finish(url: &str, res: Result<Cached, String>) {
    if let Some(tx) = lock(&PENDING).remove(url) {
        let _ = tx.send(Some(res));
    }
}

/// 等待在途结果；返回 None = 在途任务消失（panic/摘牌），按失败处理。
pub(crate) async fn wait(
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
        .open(dir.join(crate::util::stable_hash16(url)))
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(past)));
}
}

#[cfg(test)]
#[path = "../../tests/tmpdir.rs"]
mod tmpdir;

#[cfg(test)]
#[path = "../../tests/server/mitm/store_tests.rs"]
mod store_tests;

#[cfg(test)]
#[path = "../../tests/server/mitm/page_cache_tests.rs"]
mod page_cache_tests;
