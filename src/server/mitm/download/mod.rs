//! download：下载四类唯一接口——通道池 + 首字节赛马直通。
//!
//! 进门先查资产通道登记：有现成通道直接开流（多条则轮摊）；没有就并发建
//! 全套通道（全链镜像 h2 + 一条直连 h2，2s 收割、全建完提前收），然后每条
//! 通道发同一请求赛马——谁的首字节先到谁赢，其余当场掐断（掉请求，连接
//! 闲置自焚）。首字节 100ms 容差内到达的算"同时"：带 Range 全部保留轮摊
//! （IDM 多连接本色），不带 Range 只留一个。直连腿手动跟 3xx（最多 3 跳），
//! 跳终点通道+URL 随胜者登记，后续分片直打终点。全灭交回总机原链路兜底。

mod crew;

pub(in crate::server::mitm) use crew::{chain_fetch, DirectLeg};
pub(crate) use crew::discover_template;

#[cfg(test)]
#[path = "../../../tests/server/mitm/download.rs"]
mod tests;

use crate::pool::dial::Dialed;
use crate::server::protocol::BoxBody;
use crate::server::upstream::{self, stream_on, H2Upstream};
use crate::util::LogFn;
use bytes::Bytes;
use futures_util::future::select_all;
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::quiet;

/// 响应头预算（探速与复用共用）。
const HEAD_BUDGET: Duration = Duration::from_secs(5);
/// 首字节预算：头到后第一个数据帧的等待上限。
const FIRST_BYTE_BUDGET: Duration = Duration::from_secs(5);
/// 首字节"同时到达"容差：先后差在此之内的都算同时。
const SIMULTANEOUS_TOLERANCE: Duration = Duration::from_millis(100);
/// 建通道收割窗：2s 到点收割已建成的，全建完提前收。
const BUILD_WINDOW: Duration = Duration::from_secs(2);

/// 一条资产通道：镜像名（None = 直连）+ 自管 h2 连接句柄。
/// 直连腿跟跳后 resolved 记跳终点 URL，后续分片直打终点不再重跳。
#[derive(Clone)]
struct Channel {
    name: Option<String>,
    resolved: Option<String>,
    up: H2Upstream,
}

impl Channel {
    fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("直连")
    }
}

/// 资产通道登记：剥 Range 的初始 URL → 通道组 + 轮摊游标。
struct Entry {
    chans: Vec<Channel>,
    rr: usize,
}

fn registry() -> &'static Mutex<HashMap<String, Entry>> {
    static R: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 同资产建连闸：并发分片共享一次建连+赛马，谁先进门谁操盘。
fn gates() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static G: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    G.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 轮摊取通道：多条按游标轮转，单条恒取它；空登记顺带清掉。
fn registry_pick(key: &str) -> Option<Channel> {
    let mut g = registry().lock().unwrap();
    let e = g.get_mut(key)?;
    if e.chans.is_empty() {
        g.remove(key);
        return None;
    }
    let i = e.rr % e.chans.len();
    e.rr = e.rr.wrapping_add(1);
    Some(e.chans[i].clone())
}

/// 按连接 id 摘通道（复用失败快速失败）；摘空删登记。
fn registry_drop(key: &str, id: u64) {
    let mut g = registry().lock().unwrap();
    if let Some(e) = g.get_mut(key) {
        e.chans.retain(|c| c.up.id != id);
        if e.chans.is_empty() {
            g.remove(key);
        }
    }
}

/// 按连接 id 原位更新通道（直连跟跳后回写跳终点通道+URL）。
fn registry_update(key: &str, old_id: u64, ch: Channel) {
    let mut g = registry().lock().unwrap();
    if let Some(e) = g.get_mut(key) {
        for c in e.chans.iter_mut() {
            if c.up.id == old_id {
                *c = ch;
                break;
            }
        }
    }
}

/// 登记通道组；表满整盘清空（下载资产数量有限，纯防胀）。
fn registry_put(key: &str, chans: Vec<Channel>) {
    let mut g = registry().lock().unwrap();
    if g.len() >= 64 {
        g.clear();
    }
    g.insert(key.to_string(), Entry { chans, rr: 0 });
}

/// 四类进门判定（与总机判据对齐，做防御性复核）。
///
/// - release：`is_big_file_host`（objects/release-assets）或 `/releases/download` 路径
/// - codeload：`codeload.github.com`
/// - 视频 / 图片：媒体 CDN（content-type 真伪由响应校验兜住：HTML/≥300 换下家）
pub(crate) fn is_download_class(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    // release：大文件域 + release 下载路径
    if crate::pool::route::is_big_file_host(&h) || crate::pool::route::is_release_asset_path(&h, path) {
        return true;
    }
    // codeload 源码包
    if h == "codeload.github.com" {
        return true;
    }
    // 图片 / 视频媒体 CDN（头像 avatars 已知小文件，不在此列）
    matches!(
        h.as_str(),
        "user-images.githubusercontent.com"
            | "private-user-images.githubusercontent.com"
            | "media.githubusercontent.com"
            | "camo.githubusercontent.com"
    )
}

/// 进门资格：四类 + GET。
pub(crate) fn admissible(method: &http::Method, host: &str, path: &str) -> bool {
    method == http::Method::GET && is_download_class(host, path)
}

/// 纯头响应：204/304/Content-Length: 0 没有数据阶段，不参与首字节等待。
fn no_body_expected(resp: &hyper::Response<BoxBody>) -> bool {
    matches!(
        resp.status(),
        http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
    ) || resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        == Some("0")
}

/// URL 的 scheme://host 部分。
fn origin_of(url: &str) -> Option<&str> {
    let start = url.find("://")? + 3;
    let end = start + url[start..].find('/')?;
    Some(&url[..end])
}

/// 跳转地址解析：绝对 URL 原样用，相对路径贴到当前地址的 origin。
fn resolve_location(base: &str, loc: &str) -> Result<String, String> {
    let loc = loc.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    origin_of(base)
        .map(|o| format!("{o}{loc}"))
        .ok_or_else(|| format!("无法解析跳转地址: {loc}"))
}

/// 跳转地址里的 host（小写）。
fn host_of(url: &str) -> Result<String, String> {
    let o = origin_of(url).ok_or_else(|| format!("跳转地址无 host: {url}"))?;
    Ok(o.split_once("://").unwrap().1.to_lowercase())
}

/// 直连腿跟跳上限。
const MAX_REDIRECTS: usize = 3;

/// 在指定通道上发请求。镜像通道不跟跳（镜像服务端自己跟）；直连通道
/// 手动跟 3xx（最多 3 跳，逐跳按 location 的 host 取/拨通道）。
/// 返回 (响应, 跟跳后的新通道+终点 URL)：跟过跳或 resolved 有变时给出，
/// 调用方回写登记。
async fn channel_fetch_one(
    ch: &Channel,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Result<
    (
        hyper::Response<BoxBody>,
        Option<(H2Upstream, String)>,
    ),
    String,
> {
    let had_range = out.headers().get("range").is_some();
    let no_body: Option<Bytes> = None;
    // 镜像通道：原逻辑一发一收。
    if let Some(m) = &ch.name {
        let req = crew::mirror_request(out, m, orig_url)?;
        let resp = stream_on(&ch.up, &req, &no_body, HEAD_BUDGET)
            .await
            .map(|(r, _)| r)?;
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        crew::validate_mirror_response(had_range, resp.status().as_u16(), ct)
            .map_err(|e| format!("{m} {e}"))?;
        let req_range = out
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(e) = crew::stream_start_mismatch(req_range.as_deref(), &resp) {
            return Err(format!("{m} {e}"));
        }
        return Ok((resp, None));
    }
    // 直连通道：从起点（登记过的跳终点或原 URL）出发，3xx 手动跟跳。
    let mut up = ch.up.clone();
    let mut cur_url = ch.resolved.clone().unwrap_or_else(|| orig_url.to_string());
    let mut hops = 0usize;
    loop {
        let req = crew::request_for_url(out, &cur_url)?;
        let resp = stream_on(&up, &req, &no_body, HEAD_BUDGET)
            .await
            .map(|(r, _)| r)?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("状态 {} 缺 location", resp.status()))?;
            if hops >= MAX_REDIRECTS {
                return Err(format!("跟跳超限({MAX_REDIRECTS} 跳)"));
            }
            let next = resolve_location(&cur_url, loc)?;
            let target = host_of(&next)?;
            up = direct_channel(&target, log).await?.up;
            (log)(&format!(
                "[下载门] 直连跟跳 {} -> {target} (第 {} 跳)",
                resp.status(),
                hops + 1
            ));
            cur_url = next;
            hops += 1;
            continue;
        }
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        crew::validate_mirror_response(had_range, resp.status().as_u16(), ct)?;
        let req_range = out
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(e) = crew::stream_start_mismatch(req_range.as_deref(), &resp) {
            return Err(e);
        }
        // 跟过跳或终点有变：回写新通道+终点 URL。
        let upd = if hops > 0 || ch.resolved.as_deref() != Some(cur_url.as_str()) {
            Some((up, cur_url))
        } else {
            None
        };
        return Ok((resp, upd));
    }
}

/// 探速腿类型：胜出 = (通道, 响应, 首字节到达时刻)；失败 = (通道, 原因)。
type ProbeOutcome = Result<(Channel, hyper::Response<BoxBody>, Instant), (Channel, String)>;

/// 探速腿：响应头 + 首字节都到手才算完赛；首帧塞回响应不丢字节。
/// 直连腿跟跳后用跳终点通道+URL 替换自己（供赛马胜出登记）。
async fn probe_one(
    ch: Channel,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> ProbeOutcome {
    let (resp, upd) = channel_fetch_one(&ch, out, orig_url, log)
        .await
        .map_err(|e| (ch.clone(), e))?;
    let ch = match upd {
        Some((up, url)) => Channel {
            name: None,
            resolved: Some(url),
            up,
        },
        None => ch,
    };
    if no_body_expected(&resp) {
        return Ok((ch, resp, Instant::now()));
    }
    let (parts, mut body) = resp.into_parts();
    let first = match tokio::time::timeout(FIRST_BYTE_BUDGET, body.frame()).await {
        Err(_) => return Err((ch, "首字节预算超时".into())),
        Ok(None) => return Err((ch, "响应体提前结束(0B)".into())),
        Ok(Some(Err(e))) => return Err((ch, format!("体流错误: {e}"))),
        Ok(Some(Ok(f))) => f,
    };
    let data = match first.into_data() {
        Ok(d) => d,
        Err(_) => return Err((ch, "首帧非数据帧".into())),
    };
    let arrived = Instant::now();
    let resp = hyper::Response::from_parts(parts, upstream::prepend_body(vec![data], body));
    Ok((ch, resp, arrived))
}

/// 直连通道：池里现成通道直接取，没有才拨；不在路由表/串发冷却时
/// 真名 SNI 直拨兜底（跟跳落点如 S3 域可能不在路由表）。
async fn direct_channel(host: &str, log: &LogFn) -> Result<Channel, String> {
    let ips: Vec<String> = crate::pool::route::dial_targets(host)
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.ip)
        .collect();
    if let Some(up) = upstream::pick(&ips, None) {
        return Ok(Channel {
            name: None,
            resolved: None,
            up,
        });
    }
    if let Ok(up) = upstream::dial_upstream(host, log).await {
        return Ok(Channel {
            name: None,
            resolved: None,
            up,
        });
    }
    let tls = crate::pool::dial::dial_tls_simple(host)
        .await
        .map_err(|e| format!("{host} TLS 拨号失败: {e}"))?;
    let up = upstream::h2_from_dialed(host, Dialed::Tls(tls), host, log)
        .await
        .map_err(|e| format!("{host} h2 握手失败: {e}"))?;
    let up = upstream::store_h2(host, up);
    Ok(Channel {
        name: None,
        resolved: None,
        up,
    })
}

/// 镜像通道腿：TLS 拨号 → h2 握手 → 入池（镜像 host 独立键，闲置自焚）。
/// 链条目是带 scheme 的完整串（如 https://cdn.gh-proxy.org），拨号/入池
/// 用裸域名，name 保留全串（模板查找与日志用它）。
async fn mirror_channel(
    m: String,
    log: LogFn,
    tx: tokio::sync::mpsc::Sender<Result<Channel, String>>,
) {
    let bare = m
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let r = async {
        let tls = crate::pool::dial::dial_tls_simple(&bare)
            .await
            .map_err(|e| format!("{m} TLS 拨号失败: {e}"))?;
        let up = upstream::h2_from_dialed(&bare, Dialed::Tls(tls), &bare, &log)
            .await
            .map_err(|e| format!("{m} h2 握手失败: {e}"))?;
        let up = upstream::store_h2(&bare, up);
        Ok::<Channel, String>(Channel {
            name: Some(m),
            resolved: None,
            up,
        })
    }
    .await;
    let _ = tx.send(r).await;
}

/// 并发建全套通道：全链镜像 + 一条直连；2s 收割窗，全建完提前收。
async fn build_channels(host: &str, chain: &[String], log: &LogFn) -> Vec<Channel> {
    let cap = crew::mirror_chain_cap(host).unwrap_or(chain.len());
    let mirrors = &chain[..cap.min(chain.len())];
    let (tx, mut rx) = tokio::sync::mpsc::channel(mirrors.len() + 1);
    let mut total = 0usize;
    for m in mirrors {
        let m = m.clone();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_channel(m, log2, tx2));
        total += 1;
    }
    {
        let host = host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let _ = tx2.send(direct_channel(&host, &log2).await).await;
        });
        total += 1;
    }
    drop(tx);
    let deadline = Instant::now() + BUILD_WINDOW;
    let mut chans = Vec::new();
    let mut failed = 0usize;
    while chans.len() + failed < total {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break; // 2s 到点收割
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => chans.push(ch),
            Ok(Some(Err(_))) => failed += 1,
            Ok(None) => break,
            Err(_) => break, // 收割窗耗尽
        }
    }
    chans
}

/// 探速结果记账：胜者入名单并开容差窗；败者首次留痕。
fn note_probe_result(
    res: ProbeOutcome,
    winners: &mut Vec<(Channel, hyper::Response<BoxBody>, Instant)>,
    first_at: &mut Option<Instant>,
    host: &str,
    orig_url: &str,
    log: &LogFn,
) {
    match res {
        Ok((ch, resp, at)) => {
            if first_at.is_none() {
                *first_at = Some(at);
            }
            winners.push((ch, resp, at));
        }
        Err((ch, e)) => {
            if quiet::first_time("dl-probe-fail", orig_url) {
                (log)(&format!(
                    "[下载门] {host}{orig_url} {} 探速失败({e}), 看其余在途",
                    ch.label()
                ));
            }
        }
    }
}

/// 首字节赛马：每条通道发同一请求，谁先交出头+首字节谁赢；首字节
/// 容差窗内到的算"同时"全部留下。败者请求当场掐断（掉 future 即掉流）。
async fn race_first_byte<'a>(
    chans: Vec<Channel>,
    out: &'a hyper::Request<BoxBody>,
    host: &'a str,
    orig_url: &'a str,
    log: &'a LogFn,
) -> (Vec<Channel>, Option<hyper::Response<BoxBody>>) {
    let mut futs: Vec<std::pin::Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>>> =
        Vec::new();
    for ch in chans {
        futs.push(Box::pin(probe_one(ch, out, orig_url, log)));
    }
    let mut winners: Vec<(Channel, hyper::Response<BoxBody>, Instant)> = Vec::new();
    let mut first_at: Option<Instant> = None;
    while !futs.is_empty() {
        if let Some(t) = first_at {
            // 容差窗已开：窗内继续收"同时到达"，到点收工。
            let left = (t + SIMULTANEOUS_TOLERANCE).saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let sleep = tokio::time::sleep(left);
            tokio::pin!(sleep);
            tokio::select! {
                _ = &mut sleep => break,
                (res, _, rest) = select_all(std::mem::take(&mut futs)) => {
                    futs = rest;
                    note_probe_result(res, &mut winners, &mut first_at, host, orig_url, log);
                }
            }
        } else {
            let (res, _, rest) = select_all(std::mem::take(&mut futs)).await;
            futs = rest;
            note_probe_result(res, &mut winners, &mut first_at, host, orig_url, log);
        }
    }
    // 循环外收工：剩余在途 future 掉落即掐断（h2 流随 future 掉落重置）。
    drop(futs);
    if winners.is_empty() {
        return (Vec::new(), None);
    }
    winners.sort_by_key(|(_, _, t)| *t);
    let simultaneous = winners
        .iter()
        .filter(|(_, _, t)| t.duration_since(winners[0].2) <= SIMULTANEOUS_TOLERANCE)
        .count();
    let (ch0, serve, _) = winners.remove(0);
    let mut keep = vec![ch0];
    keep.extend(winners.into_iter().map(|(c, r, _)| {
        drop(r); // 同时到达者的响应丢弃（流重置），通道留下轮摊
        c
    }));
    if simultaneous > 1 {
        (log)(&format!(
            "[下载门] {host}{orig_url} 首字节同时到达 {simultaneous} 条, 全部保留"
        ));
    }
    (keep, Some(serve))
}

/// 门入口：四类 GET 通道池直通。现成通道直接开流（轮摊），没有就建全套
/// + 赛马（本请求当探速请求）。全灭返回 None 交回总机原链路兜底。
pub(in crate::server::mitm) async fn enter(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    _info: &super::UpstreamInfo,
) -> Option<hyper::Response<BoxBody>> {
    let path = super::path_of(out.uri());
    if !admissible(out.method(), host, &path) {
        return None;
    }
    let chain_host = crate::pool::route::mirror_chain_host(host, &path);
    let chain = crate::pool::mirror_chain(&chain_host);
    if chain.is_empty() {
        return None; // 零镜像：交回原链路（直连兜底）
    }
    if crate::pool::MIRROR_BREAKER.open(&chain_host) {
        return None; // 链熔断中：交回原链路按既有兜底走
    }
    // 通道名：剥 Range 的初始 URL。
    let key = format!("https://{host}{path}");

    // 同资产并发分片共享一次建连+赛马。
    let gate = {
        let mut g = gates().lock().unwrap();
        g.entry(key.clone()).or_default().clone()
    };
    let _g = gate.lock().await;

    // 现成通道复用（轮摊）；坏通道当场摘除，摘空走重建。
    loop {
        let Some(ch) = registry_pick(&key) else {
            break;
        };
        match channel_fetch_one(&ch, out, &key, log).await {
            Ok((resp, upd)) => {
                // 直连腿跟跳落定：回写跳终点通道+URL，后续分片直打终点。
                if let Some((up, url)) = upd {
                    if quiet::first_time("dl-resolved", &key) {
                        (log)(&format!(
                            "[下载门] {host}{path} 直连通道落定跳终点 {}",
                            host_of(&url).unwrap_or_default()
                        ));
                    }
                    registry_update(&key, ch.up.id, Channel {
                        name: None,
                        resolved: Some(url),
                        up,
                    });
                }
                if quiet::first_time("dl-reuse", &key) {
                    (log)(&format!("[下载门] {host}{path} 复用通道 {}", ch.label()));
                }
                return Some(resp);
            }
            Err(e) => {
                if quiet::first_time("dl-lost", &key) {
                    (log)(&format!(
                        "[下载门] {host}{path} 通道 {} 失效({e}), 摘除",
                        ch.label()
                    ));
                }
                registry_drop(&key, ch.up.id);
            }
        }
    }

    // 建全套通道（2s 收割窗）。
    let t0 = Instant::now();
    let chans = build_channels(host, &chain, log).await;
    if chans.is_empty() {
        (log)(&format!("[下载门] {host}{path} 建通道全灭(2s 窗), 交回总机兜底"));
        crate::pool::MIRROR_BREAKER.set(&chain_host);
        return None;
    }
    let names: Vec<String> = chans.iter().map(|c| c.label().to_string()).collect();
    (log)(&format!(
        "[下载门] {host}{path} 通道收割 {} 条({}, {}ms)",
        chans.len(),
        names.join("/"),
        t0.elapsed().as_millis()
    ));

    // 首字节赛马（本请求当探速请求）。
    let had_range = out.headers().get("range").is_some();
    let t1 = Instant::now();
    let (mut keep, serve) = race_first_byte(chans, out, host, &key, log).await;
    let Some(serve) = serve else {
        (log)(&format!("[下载门] {host}{path} 赛马全灭, 交回总机兜底"));
        crate::pool::MIRROR_BREAKER.set(&chain_host);
        return None;
    };
    // 不带 Range 只留一条（其余通道闲置自焚），带 Range 全留轮摊。
    if !had_range {
        keep.truncate(1);
    }
    let winner = keep[0].label().to_string();
    (log)(&format!(
        "[下载门] {host}{path} via {winner} 首字节胜出 ({}ms, 留 {} 条)",
        t1.elapsed().as_millis(),
        keep.len()
    ));
    registry_put(&key, keep);
    Some(serve)
}
