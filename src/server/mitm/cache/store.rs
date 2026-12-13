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
}

/// 资产夹层超量淘汰（管的定时清扫调）：越界按 mtime 从旧到新删。
pub(in crate::server::mitm) fn sweep_assets() {
    evict_if_over(&dir_for("github.githubassets.com"));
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
                                        put(&u, &h, st, &hdrs, &bytes);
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
            super::super::page_cache::response_from_strings(c.status, &c.hdrs, c.body, None),
            "store",
        )),
        Err(e) => {
            (log)(&format!("[库存] {host}{path} 拉取放弃({e})"));
            Err(plain_502())
        }
    }
}

// ---------- 后台重拉（管调）：同 URL 在途合并去重 ----------

/// 后台重拉：登记在途（重复触发落空），独立任务拉整包入库，与浏览器连接无关。
/// 拉法跟行走：资产走分片拉取器整包，内容域走 get_direct 整包。
pub(crate) fn refresh_bg(url: &str, host: &str, log: &LogFn) {
    if let Begin::Joined(_) = begin(url) {
        return; // 同 URL 已有任务在拉，落空
    }
    let (u, h, lg) = (url.to_string(), host.to_string(), log.clone());
    tokio::spawn(async move {
        let res = if h == "github.githubassets.com" {
            super::fetch::fetch_whole(&u, &h, &lg).await
        } else {
            fetch_whole_direct(&u, &h, &lg).await
        };
        let res = match res {
            Ok((st, hdrs, body)) => {
                let ok = st == 200;
                if ok {
                    put(&u, &h, st, &hdrs, &body);
                }
                (lg)(&format!(
                    "[库存] {u} 过期重拉{} ({}B)",
                    if ok { "入库" } else { "失败(非 200)" },
                    body.len()
                ));
                if ok {
                    Ok(Cached {
                        status: st,
                        hdrs,
                        body,
                    })
                } else {
                    Err(format!("非 200({st})"))
                }
            }
            Err(e) => Err(e),
        };
        finish(&u, res);
    });
}

/// 内容域整包直拉（后台重拉用）：get_direct 全套（通道/重试/记账），固定协商 gzip
/// （GitHub 对 br 只回明文，gzip 是它实际能给的最优档）。
async fn fetch_whole_direct(
    url: &str,
    host: &str,
    log: &LogFn,
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    let out = hyper::Request::builder()
        .uri(url)
        .header("accept", "*/*")
        .header("user-agent", crate::server::upstream::BROWSER_UA)
        .header("accept-encoding", "gzip")
        .body(crate::server::upstream::empty_body())
        .map_err(|e| format!("重拉请求构造失败({e})"))?;
    let resp = super::super::switchboard::get_direct(
        log,
        &out,
        host,
        &UpstreamInfo::default(),
        &None::<Bytes>,
    )
    .await?;
    let (parts, body) = resp.into_parts();
    let bytes =
        super::fetch::collect_stall_bounded(body, std::time::Duration::from_secs(30)).await?;
    Ok((
        parts.status.as_u16(),
        super::super::snapshot_headers(&parts.headers, &[]),
        bytes,
    ))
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
