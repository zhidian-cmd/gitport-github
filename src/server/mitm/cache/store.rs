//! 库存层：磁盘夹层 + 后台拉取合并。资产（githubassets 的 js/css/font）一个夹层，
//! 图片/头像等另一个夹层；同 URL 并发只拉一份（在途合并），命中即摸新 mtime。
use super::entry;
use crate::fsx;
use crate::server::mitm::{plain_502, UpstreamInfo};
use crate::server::upstream::{BoxBody, Incoming};
use crate::util::{lock, LogFn};
use bytes::Bytes;
use std::collections::HashMap;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
#[cfg(test)]
use std::time::Duration;
use std::time::SystemTime;

/// 资产夹层总量上限（各自独立记账淘汰，互不挤占）：githubassets 8MB，viewscreen 2MB。
const GITHUB_ASSETS_CAP_BYTES: u64 = 8 * 1024 * 1024;
const VIEWSCREEN_CAP_BYTES: u64 = 2 * 1024 * 1024;

#[cfg(test)]
pub(crate) static STORE_CAP_OVERRIDE: AtomicU64 = AtomicU64::new(0);

/// 测试覆盖单值；生产用各自默认。
fn cap(default: u64) -> u64 {
    #[cfg(test)]
    {
        let o = STORE_CAP_OVERRIDE.load(Ordering::Relaxed);
        if o != 0 {
            return o;
        }
    }
    default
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

/// 分文件夹：githubassets 与 viewscreen 各一个资产夹层（独立总量账互不挤占），
/// 图片/头像等一个夹层，首页用 keep（沿用现状目录名）。
fn dir_for(host: &str) -> std::path::PathBuf {
    #[cfg(test)]
    if let Some(d) = STORE_DIR_OVERRIDE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
    {
        return d;
    }
    let shelf = match host {
        "github.githubassets.com" => "assets",
        "viewscreen.githubusercontent.com" => "viewscreen",
        "github.com" => "keep",
        _ => "images",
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

/// 库存域分类（URL 表）：Assets 走分片器内部（Range 分片拉取），Content 由总机直答
/// （从通道池取通道整包 GET），Whole 由存函数**自己**从通道池取通道、自己发不带 Range
/// 的整包 GET、超时自己管（viewscreen 接受 Range 但分段不可靠，也不蹭 get_direct 的
/// 2s 预算），Home 是首页随请求行（路径限定恰好 / 且无查询串，由 take.rs 比对）。
pub(crate) enum Kind {
    Assets,
    Content,
    Whole,
    Home,
}

pub(crate) fn kind(host: &str) -> Option<Kind> {
    match host {
        "github.githubassets.com" => Some(Kind::Assets),
        "viewscreen.githubusercontent.com" => Some(Kind::Whole),
        "camo.githubusercontent.com"
        | "avatars.githubusercontent.com"
        | "user-images.githubusercontent.com"
        | "private-user-images.githubusercontent.com"
        | "raw.githubusercontent.com" => Some(Kind::Content),
        "github.com" => Some(Kind::Home),
        _ => None,
    }
}

/// 保鲜期（毫秒）：raw 同名会改内容取短；私图签名 URL 取保守短值；首页 7 天；
/// 资产（githubassets/viewscreen）的 URL 即内容指纹，永不过期（u64::MAX，只靠总量淘汰）。
fn ttl_ms(host: &str) -> u64 {
    match host {
        "raw.githubusercontent.com" => 10 * 60 * 1000,
        "private-user-images.githubusercontent.com" => 30 * 60 * 1000,
        "github.githubassets.com" | "viewscreen.githubusercontent.com" => u64::MAX,
        "github.com" => 7 * 24 * 60 * 60 * 1000,
        _ => 24 * 60 * 60 * 1000,
    }
}

/// 过期判定：纯函数供钉子。at=0（无出生戳）按不过期处理。
pub(crate) fn is_expired(host: &str, at_ms: u64, now_ms: u64) -> bool {
    at_ms != 0 && now_ms.saturating_sub(at_ms) > ttl_ms(host)
}

/// 出生戳伪头：入库时写进条目元数据，命中读出判 TTL 后剥离，不回给浏览器。
pub(crate) const STORED_AT: &str = "x-gitport-stored";

/// 资产类型门：只收 js/css/font（text/html 200 是错误页）。由 is_assets_host 守卫。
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
fn evict_if_over(dir: &std::path::Path, cap: u64) {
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

/// 命中 = ((状态, 头快照, 体), 出生时刻毫秒)；键不符（碰撞）/损坏当 miss，坏条目删文件自愈。
/// 取不判过期——过期条目照样交出去（先顶上），过期由管判定后重拉覆盖；
/// 命中也不摸 mtime（取对磁盘只读），摸新由管在判定新鲜时做。出生戳随返回值交取投邮箱。
pub(crate) fn take(url: &str) -> Option<(Cached, u64)> {
    // 目录按 host 分夹层；出生戳在条目头里，读出后剥离。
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
    Some((
        Cached {
            status: 200,
            hdrs,
            body: e.body,
        },
        at_ms,
    ))
}

/// 摸 mtime 复新（管在命中新鲜时调，表示最近被取过）。
pub(crate) fn touch(url: &str, host: &str) {
    let dir = dir_for(host);
    let path = dir.join(crate::util::stable_hash16(url));
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(SystemTime::now())));
}

// ---------- 写：入库 + 越界淘汰 ----------

/// 资产类域：走类型门（js/css/font），落 assets 夹层、参与总量淘汰。
fn is_assets_host(host: &str) -> bool {
    matches!(
        host,
        "github.githubassets.com" | "viewscreen.githubusercontent.com"
    )
}

/// 入库；非 200、类型门不过不收（返回拒存/失败原因，调用方记日志）。单条无大小上限。
/// 台账在写前取基线（写后扫描会把本条算两次），覆盖同名 URL 时扣旧账。
pub(crate) fn put(
    url: &str,
    host: &str,
    status: u16,
    hdrs: &[Vec<String>],
    body: &[u8],
) -> Result<(), String> {
    if status != 200 {
        return Err(format!("非 200({status})"));
    }
    // 资产类：内容门（js/css/font）；图片/首页：照单全收。单条无大小上限，
    // 夹层总量超 8MB 由管的定时清扫按 mtime 淘汰。
    if is_assets_host(host) && !storeable_hdrs(hdrs) {
        return Err("资产类型门不过(非 js/css/font)".to_string());
    }
    let dir = dir_for(host);
    if !ensure_dir(&dir) {
        return Err("缓存目录创建失败".to_string());
    }
    // 出生戳写进条目元数据（管判 TTL 后剥离）。
    let mut hdrs: Vec<Vec<String>> = hdrs.to_vec();
    hdrs.push(vec![STORED_AT.to_string(), crate::util::now_ms().to_string()]);
    let path = dir.join(crate::util::stable_hash16(url));
    let pre = total_of(&dir);
    let existed = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let buf = entry::encode(url, &hdrs, body);
    fsx::write_atomic(&path, &buf).map_err(|e| e.to_string())?;
    set_total(&dir, pre.saturating_sub(existed) + buf.len() as u64);
    Ok(())
}

/// 资产夹层超量淘汰（管的定时清扫调）：各夹层独立记账，越界按 mtime 从旧到新删。
pub(in crate::server::mitm) fn sweep_assets() {
    evict_if_over(&dir_for("github.githubassets.com"), cap(GITHUB_ASSETS_CAP_BYTES));
    evict_if_over(&dir_for("viewscreen.githubusercontent.com"), cap(VIEWSCREEN_CAP_BYTES));
}

/// 图片夹层定时清扫（管的定时清扫调）：超"保鲜期 + 7 天宽限"的条目删。
/// 宽限给管的过期重拉留时间：重拉一直失败的条目最多留 7 天。
pub(in crate::server::mitm) fn sweep_images() {
    let dir = dir_for("camo.githubusercontent.com");
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let now = crate::util::now_ms();
    const GRACE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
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
        let ttl = ttl_ms(&host);
        if at != 0 && now.saturating_sub(at) > ttl.saturating_add(GRACE_MS) {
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

// ---------- 内容直答：同 URL 合并等一份，独立任务拉取入库 ----------

/// 内容五域直答：未命中派独立拉取任务（与浏览器解耦，跳转掐断不伤入库），同 URL 合并等一份。
/// Ok = (组装好的响应, "store")；Err = 最终 502（拉取放弃）。
pub(in crate::server::mitm) async fn serve_content(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
    path: &str,
) -> Result<(axum::response::Response<BoxBody>, &'static str), axum::response::Response<BoxBody>> {
    let url = format!("https://{host}{path}");
    let rx = match begin(&url) {
        Begin::Joined(rx) => rx,
        Begin::Started(rx) => {
            // 独立拉取复用 get_direct 全套（通道/重试/记账）；剥条件头要全量 200 入库。
            match crate::server::upstream::upstream_request(req, host) {
                Ok(mut out) => {
                    out.headers_mut().remove("if-none-match");
                    out.headers_mut().remove("if-modified-since");
                    let (lg, u, h) = (log.clone(), url.clone(), host.to_string());
                    tokio::spawn(async move {
                        let res = match super::super::switchboard::get_direct(
                            &lg,
                            &out,
                            &h,
                            &UpstreamInfo::default(),
                            &None::<Bytes>,
                        )
                        .await
                        {
                            Ok(resp) => {
                                let (parts, body) = resp.into_parts();
                                match super::fetch::collect_stall_bounded(
                                    body,
                                    std::time::Duration::from_secs(30),
                                )
                                .await
                                {
                                    Ok(bytes) => {
                                        let hdrs =
                                            super::super::snapshot_headers(&parts.headers, &[]);
                                        let st = parts.status.as_u16();
                                        if let Err(e) = put(&u, &h, st, &hdrs, &bytes) {
                                            (lg)(&format!("[库存] {u} 入库失败({e})"));
                                        }
                                        Ok(Cached {
                                            status: st,
                                            hdrs,
                                            body: bytes,
                                        })
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                            Err(e) => Err(e),
                        };
                        finish(&u, res);
                    });
                    rx
                }
                Err(e) => {
                    (log)(&format!("[库存] {host}{path} 上游请求构造失败({e})"));
                    return Err(plain_502());
                }
            }
        }
    };
    let res = match wait(rx).await {
        Some(res) => res,
        None => Err("拉取任务消失".to_string()),
    };
    match res {
        Ok(c) => Ok((
            response_from_strings(c.status, &c.hdrs, c.body, None),
            "store",
        )),
        Err(e) => {
            (log)(&format!("[库存] {host}{path} 拉取放弃({e})"));
            Err(plain_502())
        }
    }
}

// ---------- 续期（管调）：带凭证问一句，304 续期 / 200 覆盖 / 回退整包重拉 ----------

/// 从头快照挑一个头的值（续期凭证提取用）。
pub(crate) fn header_of(hdrs: &[Vec<String>], name: &str) -> Option<String> {
    hdrs.iter()
        .find(|p| p[0].eq_ignore_ascii_case(name))
        .map(|p| p[1].clone())
}

/// 续期问询结果分类（纯函数供钉子）：304 续期（内容没变，只续保鲜期）、
/// 200 覆盖（内容变了）、其余（404/403 等）回退整包重拉。
pub(crate) enum ProbeAction {
    Revalidate,
    Replace,
    Fallback,
}

pub(crate) fn classify_probe(status: u16) -> ProbeAction {
    match status {
        304 => ProbeAction::Revalidate,
        200 => ProbeAction::Replace,
        _ => ProbeAction::Fallback,
    }
}

/// 续期凭证 → 条件请求头；没凭证就是空表（那次问询自然就是整包重拉）。
fn revalidate_conds(
    etag: &Option<String>,
    last_modified: &Option<String>,
) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(t) = etag {
        v.push(("if-none-match".to_string(), t.clone()));
    }
    if let Some(m) = last_modified {
        v.push(("if-modified-since".to_string(), m.clone()));
    }
    v
}

/// 304 续期：条目内容与头不动，只把出生戳更新到现在（保鲜期重新起算）。
/// 条目重写一次小文件（头段换个时间戳），记账同步修正。
fn touch_revalidate(url: &str, host: &str, log: &LogFn) {
    let dir = dir_for(host);
    let path = dir.join(crate::util::stable_hash16(url));
    let Ok(raw) = std::fs::read(&path) else {
        (log)("[缓存] 续期时条目已不在, 跳过");
        return;
    };
    let Ok(e) = entry::decode(&raw, url) else {
        return;
    };
    let mut hdrs: Vec<Vec<String>> = e
        .headers
        .iter()
        .map(|(k, v)| {
            vec![k.as_str().to_string(), v.to_str().unwrap_or("").to_string()]
        })
        .collect();
    hdrs.retain(|p| !p[0].eq_ignore_ascii_case(STORED_AT));
    hdrs.push(vec![STORED_AT.to_string(), crate::util::now_ms().to_string()]);
    let pre = total_of(&dir);
    let existed = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let buf = entry::encode(url, &hdrs, &e.body);
    if fsx::write_atomic(&path, &buf).is_ok() {
        set_total(&dir, pre.saturating_sub(existed) + buf.len() as u64);
    }
}

/// 回退：无条件 GET 整包重拉，200 才落盘覆盖（非 200 条目不动，旧版继续顶上）。
async fn fallback_pull(u: &str, h: &str, lg: &LogFn) -> Result<Cached, String> {
    let (up, _) = crate::pool::get_or_build(h, lg).await?;
    let (st, hdrs, body) = super::fetch::pull_whole_plain(up, u, h, lg, &[]).await?;
    if st != 200 {
        return Err(format!("非 200({st})"));
    }
    if let Err(e) = put(u, h, 200, &hdrs, &body) {
        (lg)(&format!("[库存] {u} 重拉入库失败({e})"));
    }
    Ok(Cached {
        status: 200,
        hdrs,
        body,
    })
}

/// 过期续期（管调）：登记在途（重复触发落空），独立任务带凭证问一句——
/// 304 只续保鲜期、200 新内容覆盖、没凭证或问不出结果回退整包重拉。
/// 任务与浏览器解耦：先顶上的旧版不受影响，这里无感后台执行。
pub(crate) fn revalidate(
    url: &str,
    host: &str,
    etag: Option<String>,
    last_modified: Option<String>,
    log: &LogFn,
) {
    if let Begin::Joined(_) = begin(url) {
        return; // 同 URL 已有任务在拉，落空
    }
    let (u, h, lg) = (url.to_string(), host.to_string(), log.clone());
    tokio::spawn(async move {
        let conds = revalidate_conds(&etag, &last_modified);
        let res = match crate::pool::get_or_build(&h, &lg).await {
            Ok((up, _)) => match super::fetch::pull_whole_plain(up, &u, &h, &lg, &conds).await {
                Ok((st, _hdrs, _body)) => match classify_probe(st) {
                    ProbeAction::Revalidate => {
                        touch_revalidate(&u, &h, &lg);
                        (lg)(&format!("[库存] {u} 续期成功(304), 保鲜期重新起算"));
                        Ok(Cached {
                            status: 304,
                            hdrs: Vec::new(),
                            body: Bytes::new(),
                        })
                    }
                    ProbeAction::Replace => {
                        (lg)(&format!("[库存] {u} 续期发现已更新(200), 覆盖入库"));
                        fallback_pull(&u, &h, &lg).await
                    }
                    ProbeAction::Fallback => {
                        (lg)(&format!("[库存] {u} 续期问询回 {st}, 回退整包重拉"));
                        fallback_pull(&u, &h, &lg).await
                    }
                },
                Err(e) => {
                    (lg)(&format!("[库存] {u} 续期问询失败({e}), 回退整包重拉"));
                    fallback_pull(&u, &h, &lg).await
                }
            },
            Err(e) => Err(format!("要通道失败: {e}")),
        };
        finish(&u, res);
    });
}
// ---------- 响应构造与首页随请求入库 ----------

/// 由 (状态, 字符串头对, 体) 重建响应：坏头对跳过。tag=Some 时打 x-gitport-cache 标。
/// 缓存层唯一的响应构造器（命中回放、库存组装、分片交付共用）。
pub(crate) fn response_from_strings(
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
    let mut hdrmap = hyper::HeaderMap::new();
    for (k, v) in pairs {
        hdrmap.insert(k, v);
    }
    let mut resp = hyper::Response::builder()
        .status(status)
        .body(crate::server::upstream::full_body(body))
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

/// 从响应头读实际编码。
fn response_encoding(headers: &http::HeaderMap) -> &'static str {
    headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(body_encoding)
        .unwrap_or("identity")
}

/// 解压后取前 8KB 转小写（闸门页嗅探用）。
fn plain_prefix(bytes: &[u8], enc: &str) -> String {
    let plain = super::super::defuse::decompress_partial(bytes, enc, 8192);
    String::from_utf8_lossy(&plain).to_lowercase()
}

/// HTML 完整性：末 2KB 有 </html>。
fn html_complete(bytes: &[u8], enc: &str) -> bool {
    let full = super::super::defuse::decompress_partial(bytes, enc, 32 << 20);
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

/// no-store 不落盘。
fn resp_no_store(headers: &http::HeaderMap) -> bool {
    headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("no-store"))
}

/// 首页单条上限：解压后 2MB。
const HOME_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// 首页门检（随请求写入侧）：解压后 ≤2MB、无 no-store、HTML 完整（</html>）、非闸门页。
/// Some = 拒存原因。
fn home_reject_reason(
    bytes: &[u8],
    enc: &str,
    headers: &http::HeaderMap,
) -> Option<&'static str> {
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

/// 随请求入库（首页行）：收干这次请求自己的直连响应 → 门检 → 解压存明文（spawn_blocking
/// 落盘，主路径零磁盘等待）→ 原响应照常交回浏览器（体与头原样，含压缩）。
/// 收体失败回 502（上游断了）；门检不过只记日志、响应照常交付。
pub(in crate::server::mitm) async fn store_home_response(
    url: &str,
    host: &str,
    log: &LogFn,
    resp: axum::response::Response<BoxBody>,
) -> axum::response::Response<BoxBody> {
    if resp.status() != http::StatusCode::OK {
        return resp; // 非 200 不收
    }
    let (parts, body) = resp.into_parts();
    let collected = match super::fetch::collect_stall_bounded(
        body,
        std::time::Duration::from_secs(30),
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            (log)(&format!("[缓存] 首页收体失败({e})"));
            return hyper::Response::builder()
                .status(http::StatusCode::BAD_GATEWAY)
                .body(crate::server::upstream::full_body(Bytes::from_static(
                    b"page collect failed",
                )))
                .unwrap();
        }
    };
    let enc = response_encoding(&parts.headers);
    // 门检在解压后做（完整性/闸门页要看明文）。
    if let Some(why) = home_reject_reason(&collected, enc, &parts.headers) {
        (log)(&format!("[缓存] 首页不落盘({why})"));
        return hyper::Response::from_parts(parts, crate::server::upstream::full_body(collected));
    }
    // 解压存明文：压缩体现解压，明文直存；解压失败不落盘、响应照常交回。
    let plain = if enc == "identity" {
        collected.clone()
    } else {
        let p = super::super::defuse::decompress_partial(
            &collected,
            enc,
            HOME_MAX_BODY_BYTES + 1,
        );
        if p.is_empty() && !collected.is_empty() {
            (log)("[缓存] 首页解压失败, 不落盘");
            return hyper::Response::from_parts(
                parts,
                crate::server::upstream::full_body(collected),
            );
        }
        Bytes::from(p)
    };
    if plain.len() > HOME_MAX_BODY_BYTES {
        (log)(&format!(
            "[缓存] 首页解压后超 2MB({}), 不落盘",
            plain.len()
        ));
        return hyper::Response::from_parts(parts, crate::server::upstream::full_body(collected));
    }
    // 条目头剥压缩痕迹（存的是明文），补明文长度；Set-Cookie 由 snapshot_headers 恒剔除。
    let mut hdrs = super::super::snapshot_headers(
        &parts.headers,
        &["content-encoding", "content-length"],
    );
    hdrs.push(vec!["content-length".to_string(), plain.len().to_string()]);
    let (u, h, lg) = (url.to_string(), host.to_string(), log.clone());
    tokio::task::spawn_blocking(move || {
        if let Err(e) = put(&u, &h, 200, &hdrs, &plain) {
            (lg)(&format!("[缓存] 首页后台写盘失败({e})"));
        }
    });
    hyper::Response::from_parts(parts, crate::server::upstream::full_body(collected))
}

/// 删条目（管的随请求行过期处理）：直接删，下一次请求未命中随请求存新。
pub(crate) fn remove(url: &str, host: &str) {
    let _ = std::fs::remove_file(dir_for(host).join(crate::util::stable_hash16(url)));
}

/// keep 夹层定时清扫（管的定时清扫调）：mtime 超 7 天的清掉（沿用现状判据）。
pub(in crate::server::mitm) fn sweep_keep() {
    let Ok(rd) = std::fs::read_dir(dir_for("github.com")) else {
        return;
    };
    let now = SystemTime::now();
    const KEEP_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
    for e in rd.flatten() {
        let expired = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d.as_millis() as u64 > KEEP_MAX_AGE_MS)
            .unwrap_or(false);
        if expired {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

// ---------- 资产行叫存：在途合并 + 独立任务分片拉取入库 ----------

/// 资产行（githubassets）叫存：未命中登记在途（同 URL 并发等一份），独立任务走
/// 分片拉取器整包拉取入库——任务与浏览器解耦，跳转掐断不伤入库（下个访问者秒回）。
/// Ok = (组装好的响应, "store")；Err = 最终 502（拉取放弃）。
pub(in crate::server::mitm) async fn serve_assets(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
    path: &str,
) -> Result<(axum::response::Response<BoxBody>, &'static str), axum::response::Response<BoxBody>> {
    let url = format!("https://{host}{path}");
    let referer = req
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let rx = match begin(&url) {
        Begin::Joined(rx) => rx,
        Begin::Started(rx) => {
            let (u, h, r, lg) = (url.clone(), host.to_string(), referer.clone(), log.clone());
            tokio::spawn(async move {
                let res = match crate::pool::get_or_build(&h, &lg).await {
                    Ok((up, _)) => match super::fetch::pull_on(up, &u, &h, r.as_deref(), &lg).await
                    {
                        Ok((st, hdrs, body)) => {
                            let p = u.split("//").nth(1).unwrap_or(&u).to_string();
                            match put(&u, &h, st, &hdrs, &body) {
                                Ok(_) => {
                                    if super::super::quiet::first_time("storeput", &p) {
                                        (lg)(&format!(
                                            "[库存] {p} 后台拉取入库 ({}B)",
                                            body.len()
                                        ));
                                    }
                                }
                                Err(e) => (lg)(&format!("[库存] {p} 入库失败({e})")),
                            }
                            Ok(Cached {
                                status: st,
                                hdrs,
                                body,
                            })
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(format!("要通道失败: {e}")),
                };
                finish(&u, res);
            });
            rx
        }
    };
    let res = match wait(rx).await {
        Some(res) => res,
        None => Err("拉取任务消失".to_string()),
    };
    match res {
        Ok(c) => Ok((
            response_from_strings(c.status, &c.hdrs, c.body, None),
            "store",
        )),
        Err(e) => {
            (log)(&format!("[库存] {host}{path} 拉取放弃({e})"));
            Err(plain_502())
        }
    }
}

// ---------- 整包直答（viewscreen）：存函数自己取通道、自己拉、超时自己管 ----------

/// viewscreen 直答：begin 在途合并；未命中派独立任务——**从通道池取通道（get_or_build），
/// 自己发一个不带 Range 的整包 GET（30s 停滞界自管，不蹭 get_direct 的预算与记账）**，
/// 拉完入库。任务与浏览器解耦：浏览器断开无所谓，总会自己拉完。
pub(in crate::server::mitm) async fn serve_whole(
    log: &LogFn,
    _req: &hyper::Request<Incoming>,
    host: &str,
    path: &str,
) -> Result<(axum::response::Response<BoxBody>, &'static str), axum::response::Response<BoxBody>> {
    let url = format!("https://{host}{path}");
    let rx = match begin(&url) {
        Begin::Joined(rx) => rx,
        Begin::Started(rx) => {
            let (u, h, lg) = (url.clone(), host.to_string(), log.clone());
            tokio::spawn(async move {
                let res = match crate::pool::get_or_build(&h, &lg).await {
                    Ok((up, _)) => match super::fetch::pull_whole_plain(up, &u, &h, &lg, &[]).await {
                        Ok((st, hdrs, body)) => {
                            if let Err(e) = put(&u, &h, st, &hdrs, &body) {
                                (lg)(&format!("[库存] {u} 入库失败({e})"));
                            }
                            Ok(Cached {
                                status: st,
                                hdrs,
                                body,
                            })
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(format!("要通道失败: {e}")),
                };
                finish(&u, res);
            });
            rx
        }
    };
    let res = match wait(rx).await {
        Some(res) => res,
        None => Err("拉取任务消失".to_string()),
    };
    match res {
        Ok(c) => Ok((
            response_from_strings(c.status, &c.hdrs, c.body, None),
            "store",
        )),
        Err(e) => {
            (log)(&format!("[库存] {host}{path} 拉取放弃({e})"));
            Err(plain_502())
        }
    }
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

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/store.rs"]
mod store_tests;
