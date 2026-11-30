//! download：下载四类唯一接口——通道池 + 首字节赛马直通。
//!
//! 进门先查资产通道登记：有现成通道直接开流（多条则轮摊）；没有就并发建
//! 全套通道（全链镜像 h2 + 一条直连 h2，2s 收割、全建完提前收），然后每条
//! 通道发同一请求赛马——谁的首字节先到谁赢，其余当场掐断（掉请求，连接
//! 闲置自焚）。首字节 100ms 容差内到达的算"同时"：带 Range 全部保留轮摊
//! （IDM 多连接本色），不带 Range 只留一个。直连腿手动跟 3xx（最多 3 跳），
//! 跳终点通道+URL 随胜者登记，后续分片直打终点。全灭交回总机原链路兜底。
//!
//! 冻结救援：每个下载响应体包一层看门狗，爬坡时间（赛马实测首字节时延，
//! 逐通道各自记录）内无数据即判阻塞——后台拨救援通道（原通道原地等不受
//! 干扰），爬坡+建连时间后仍哑就从已交付字节发续传 Range 拼接上位，客户
//! 端响应从头到尾不断。原通道中途复活则救援作废，代价仅一次拨号。

pub(crate) mod mirror;

pub(crate) use mirror::discover_template;
#[cfg(test)]
#[path = "../../../tests/server/mitm/download.rs"]
mod tests;

use crate::pool::dial::Dialed;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream::{self, stream_on, H2Upstream};
use crate::util::LogFn;
use bytes::Bytes;
use futures_util::future::select_all;
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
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

/// 镜像链熔断 60s（下载门全灭置位，门内成功即清）。
static MIRROR_BREAKER: crate::pool::Breaker = crate::pool::Breaker::new(60);
/// 救援静默阈值：完全无数据 3s 才判冻结。独立固定值，与首字节爬坡无关——
/// 爬坡是"请求发出→首字节"的时延，拿去当稳态帧间隔线会把慢速传输误判成
/// 阻塞（实测 545ms 爬坡对 550ms 帧间隔曾引发全量误判风暴）。
const RESCUE_QUIET: Duration = Duration::from_secs(3);
/// 救援尝试上限：连续失败 N 次放弃该流救援，回退客户端断点续传，杜绝拨号风暴。
const RESCUE_MAX_ATTEMPTS: u32 = 3;
/// 救援通道拨号窗：并发发车先建先用，窗内全灭按救援失败处理。
const RESCUE_DIAL_WINDOW: Duration = Duration::from_millis(1500);
/// 救援续传请求预算：含直连跟跳与响应头（拨号另计）。
const RESCUE_HEAD_BUDGET: Duration = Duration::from_secs(6);

/// 一条资产通道：镜像名（None = 直连）+ 自管 h2 连接句柄。
/// 直连腿跟跳后 resolved 记跳终点 URL，后续分片直打终点不再重跳。
/// ramp = 赛马实测爬坡（请求发出→首字节时延），看门狗静默判阻塞的阈值基准。
#[derive(Clone)]
struct Channel {
    name: Option<String>,
    resolved: Option<String>,
    up: H2Upstream,
    ramp: Duration,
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

/// 救援通道入组（同连接已在组内则跳过）；无登记则新建。
fn registry_adopt(key: &str, ch: Channel) {
    let mut g = registry().lock().unwrap();
    if g.len() >= 64 {
        g.clear();
    }
    let e = g
        .entry(key.to_string())
        .or_insert(Entry { chans: Vec::new(), rr: 0 });
    if !e.chans.iter().any(|c| c.up.id == ch.up.id) {
        e.chans.push(ch);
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
/// - release：release 资产域直击 或 github.com `/releases/download` 路径
/// - codeload：`codeload.github.com`
/// - 视频 / 图片：媒体 CDN（content-type 真伪由响应校验兜住：HTML/≥300 换下家）
pub(crate) fn is_download_class(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    // release：资产域直击（302 落点被客户端直发）+ release 下载路径
    if matches!(
        h.as_str(),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com"
    ) || mirror::is_release_asset_path(&h, path)
    {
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
        let req = mirror::mirror_request(out, m, orig_url)?;
        let resp = stream_on(&ch.up, &req, &no_body, HEAD_BUDGET)
            .await
            .map(|(r, _)| r)?;
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        mirror::validate_mirror_response(had_range, resp.status().as_u16(), ct)
            .map_err(|e| format!("{m} {e}"))?;
        let req_range = out
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(e) = mirror::stream_start_mismatch(req_range.as_deref(), &resp) {
            return Err(format!("{m} {e}"));
        }
        return Ok((resp, None));
    }
    // 直连通道：从起点（登记过的跳终点或原 URL）出发，3xx 手动跟跳。
    let mut up = ch.up.clone();
    let mut cur_url = ch.resolved.clone().unwrap_or_else(|| orig_url.to_string());
    let mut hops = 0usize;
    loop {
        let req = mirror::request_for_url(out, &cur_url)?;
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
        mirror::validate_mirror_response(had_range, resp.status().as_u16(), ct)?;
        let req_range = out
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(e) = mirror::stream_start_mismatch(req_range.as_deref(), &resp) {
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
    let t0 = Instant::now();
    let (resp, upd) = channel_fetch_one(&ch, out, orig_url, log)
        .await
        .map_err(|e| (ch.clone(), e))?;
    let mut ch = match upd {
        Some((up, url)) => Channel {
            name: None,
            resolved: Some(url),
            up,
            ramp: t0.elapsed(),
        },
        None => ch,
    };
    if no_body_expected(&resp) {
        ch.ramp = t0.elapsed();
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
    ch.ramp = t0.elapsed(); // 爬坡 = 请求发出 → 首字节，看门狗静默阈值的基准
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
            ramp: Duration::ZERO,
        });
    }
    if let Ok(up) = upstream::dial_upstream(host, log).await {
        return Ok(Channel {
            name: None,
            resolved: None,
            up,
            ramp: Duration::ZERO,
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
        ramp: Duration::ZERO,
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
            ramp: Duration::ZERO,
        })
    }
    .await;
    let _ = tx.send(r).await;
}

/// 并发建全套通道：全链镜像 + 一条直连；2s 收割窗，全建完提前收。
async fn build_channels(host: &str, chain: &[String], log: &LogFn) -> Vec<Channel> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(chain.len() + 1);
    let mut total = 0usize;
    for m in chain {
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
    let chain_host = mirror::mirror_chain_host(host, &path);
    let chain = mirror::mirror_chain(&chain_host);
    if chain.is_empty() {
        return None; // 零镜像：交回原链路（直连兜底）
    }
    if MIRROR_BREAKER.open(&chain_host) {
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
                        ramp: ch.ramp,
                    });
                }
                if quiet::first_time("dl-reuse", &key) {
                    (log)(&format!("[下载门] {host}{path} 复用通道 {}", ch.label()));
                }
                MIRROR_BREAKER.clear(&chain_host);
                let resp =
                    wrap_rescuable(resp, ch.clone(), &key, out, &chain_host, log, host, &path);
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
        MIRROR_BREAKER.set(&chain_host);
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
        MIRROR_BREAKER.set(&chain_host);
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
    let serve = wrap_rescuable(serve, keep[0].clone(), &key, out, &chain_host, log, host, &path);
    registry_put(&key, keep);
    MIRROR_BREAKER.clear(&chain_host);
    Some(serve)
}

// ───────────────────────── 冻结救援：看门狗 + 续传拼接 ─────────────────────────

/// 冻结救援上下文：看门狗与救援任务共享的只读参数。
struct RescueCtx {
    /// 资产通道名（剥 Range 的初始 URL），同时是续传请求的直连起点 URL。
    key: String,
    /// 原请求方法（恒 GET）与头快照，救援请求按原样重放（Range 另行覆盖）。
    method: http::Method,
    headers: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
    /// 原请求 Range 起点；无 Range = 0。
    range_start: u64,
    /// 原请求 Range 终点（含）；无 Range = None。
    range_end: Option<u64>,
    /// 整对象总长（Content-Range 尾段 / Content-Length），对齐校验用。
    total: Option<u64>,
    /// 镜像链键（救援拨号发车用）。
    chain_host: String,
    /// 日志前缀 {host}{path}。
    label: String,
    log: LogFn,
}

/// 下载门响应包看门狗：非 200/206 或范围不可解析的原样返回不包。
#[allow(clippy::too_many_arguments)]
fn wrap_rescuable(
    resp: hyper::Response<BoxBody>,
    src: Channel,
    key: &str,
    out: &hyper::Request<BoxBody>,
    chain_host: &str,
    log: &LogFn,
    host: &str,
    path: &str,
) -> hyper::Response<BoxBody> {
    if no_body_expected(&resp) {
        return resp;
    }
    let st = resp.status();
    if st != http::StatusCode::OK && st != http::StatusCode::PARTIAL_CONTENT {
        return resp;
    }
    // 原请求区间：bytes=A-B / bytes=A-；后缀或多段范围不认识，不包。
    let Some(req_range) = out.headers().get("range").and_then(|v| v.to_str().ok()) else {
        return wrap_plain(resp, src, key, out, chain_host, log, host, path);
    };
    let Some((range_start, range_end)) = parse_range(req_range) else {
        return resp;
    };
    // 整对象总长：206 取 Content-Range 尾段，200 取 Content-Length。
    let total = resp
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range)
        .and_then(|(_, _, t)| t)
        .or_else(|| {
            resp.headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
        });
    let headers: Vec<_> = out
        .headers()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let ctx = Arc::new(RescueCtx {
        key: key.to_string(),
        method: out.method().clone(),
        headers,
        range_start,
        range_end,
        total,
        chain_host: chain_host.to_string(),
        label: format!("{host}{path}"),
        log: log.clone(),
    });
    let (parts, body) = resp.into_parts();
    let wd = Watchdog {
        inner: Some(body),
        rescue: None,
        triggered_at: None,
        delivered: 0,
        last_data: Instant::now(),
        timer: QuietTimer::new(),
        rescue_fails: 0,
        done: false,
        failed: false,
        src,
        ctx,
    };
    hyper::Response::from_parts(parts, BoxBody::new(wd))
}

/// 无 Range 的裸响应同样包看门狗（续传按 bytes=N- 开区间）。
#[allow(clippy::too_many_arguments)]
fn wrap_plain(
    resp: hyper::Response<BoxBody>,
    src: Channel,
    key: &str,
    out: &hyper::Request<BoxBody>,
    chain_host: &str,
    log: &LogFn,
    host: &str,
    path: &str,
) -> hyper::Response<BoxBody> {
    let total = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let headers: Vec<_> = out
        .headers()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let ctx = Arc::new(RescueCtx {
        key: key.to_string(),
        method: out.method().clone(),
        headers,
        range_start: 0,
        range_end: None,
        total,
        chain_host: chain_host.to_string(),
        label: format!("{host}{path}"),
        log: log.clone(),
    });
    let (parts, body) = resp.into_parts();
    let wd = Watchdog {
        inner: Some(body),
        rescue: None,
        triggered_at: None,
        delivered: 0,
        last_data: Instant::now(),
        timer: QuietTimer::new(),
        rescue_fails: 0,
        done: false,
        failed: false,
        src,
        ctx,
    };
    hyper::Response::from_parts(parts, BoxBody::new(wd))
}

/// 静默自唤醒定时器：冻结时底层 body 不会再唤醒 waker，靠它到点主动唤醒
/// poll_frame 执行判阻塞。deadline 随 last_data 前移：每次数据到达后重新挂表，
/// 只有真正静默满阈值才会 fired，健康连接（哪怕很慢）不会误触发。
struct QuietTimer {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl QuietTimer {
    fn new() -> Self {
        Self { sleep: None }
    }

    /// 注册唤醒并返回静默是否已满阈值。deadline 变化（数据到达/换通道）
    /// 即重建 Sleep；到期后 Sleep 保持 Ready 直到下次数据前移 deadline。
    fn poll(&mut self, cx: &mut Context<'_>, last_data: Instant, threshold: Duration) -> bool {
        let deadline = tokio::time::Instant::from_std(last_data) + threshold;
        match self.sleep.as_mut() {
            Some(t) if t.deadline() == deadline => {}
            _ => self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
        }
        self.sleep.as_mut().unwrap().as_mut().poll(cx).is_ready()
    }
}

/// 看门狗响应体：逐帧计数已交付字节；静默超该通道爬坡（下限兜底）判阻塞
/// → 拨救援通道 → 爬坡+建连后仍哑即从已交付字节续传拼接上位。原通道中途
/// 出数据则救援作废（仅损失一次拨号）。救援也失败 → 响应截断（客户端断点续传兜底）。
struct Watchdog {
    inner: Option<BoxBody>,
    rescue: Option<tokio::sync::oneshot::Receiver<Result<(Channel, BoxBody), String>>>,
    /// 触发救援时的 delivered 快照：结果到达时对比判"原通道已复活"。
    triggered_at: Option<u64>,
    delivered: u64,
    last_data: Instant,
    /// 自唤醒静默定时器：冻结时底层 body 不唤醒 waker，靠它在阈值到点主动
    /// 唤醒 poll_frame 执行检测。
    timer: QuietTimer,
    /// 救援连续失败计数：达到 RESCUE_MAX_ATTEMPTS 后放弃该流救援。
    rescue_fails: u32,
    done: bool,
    failed: bool,
    src: Channel,
    ctx: Arc<RescueCtx>,
}

impl http_body::Body for Watchdog {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            // 1. 救援结果优先结算（在途则顺带注册唤醒）。
            if let Some(rx) = this.rescue.as_mut() {
                match Pin::new(rx).poll(cx) {
                    Poll::Ready(Ok(Ok((rch, new_body)))) => {
                        this.rescue = None;
                        if this.triggered_at == Some(this.delivered) {
                            (this.ctx.log)(&format!(
                                "[下载门] {} 通道 {} 静默未解, 救援通道 {} 从字节 {} 接管",
                                this.ctx.label,
                                this.src.label(),
                                rch.label(),
                                this.delivered
                            ));
                            registry_drop(&this.ctx.key, this.src.up.id);
                            registry_adopt(&this.ctx.key, rch.clone());
                            this.src = rch;
                            this.inner = Some(new_body);
                            this.triggered_at = None;
                        } else {
                            (this.ctx.log)(&format!(
                                "[下载门] {} 原通道 {} 已恢复出数据, 救援作废",
                                this.ctx.label,
                                this.src.label()
                            ));
                            drop(new_body);
                            if this.inner.is_none() {
                                this.failed = true;
                                return Poll::Ready(Some(Err(std::io::Error::other(
                                    "下载门源中断且救援作废",
                                ))));
                            }
                        }
                    }
                    Poll::Ready(Ok(Err(e))) => {
                        this.rescue = None;
                        if this.inner.is_none() {
                            this.failed = true;
                            (this.ctx.log)(&format!(
                                "[下载门] {} 救援失败({e}), 响应截断交客户端断点续传",
                                this.ctx.label
                            ));
                            return Poll::Ready(Some(Err(std::io::Error::other(
                                "下载门救援失败",
                            ))));
                        }
                        // 源还活着（只是慢）：失败计入退避，封顶后放弃救援。
                        this.rescue_fails += 1;
                        if this.rescue_fails >= RESCUE_MAX_ATTEMPTS {
                            (this.ctx.log)(&format!(
                                "[下载门] {} 救援连续 {} 次失败, 放弃该流救援, 交客户端断点续传",
                                this.ctx.label, RESCUE_MAX_ATTEMPTS
                            ));
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        this.rescue = None;
                        if this.inner.is_none() {
                            this.failed = true;
                            (this.ctx.log)(&format!(
                                "[下载门] {} 救援任务消失, 响应截断交客户端断点续传",
                                this.ctx.label
                            ));
                            return Poll::Ready(Some(Err(std::io::Error::other(
                                "下载门救援任务消失",
                            ))));
                        }
                        this.rescue_fails += 1;
                    }
                    Poll::Pending => {}
                }
            }
            // 2. 无内层（源已断）：等救援结果，没了就截断。
            let Some(inner) = this.inner.as_mut() else {
                if this.rescue.is_some() {
                    return Poll::Pending;
                }
                this.failed = true;
                return Poll::Ready(Some(Err(std::io::Error::other("下载门源中断"))));
            };
            match Pin::new(inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(f))) => {
                    if let Some(d) = f.data_ref() {
                        this.delivered += d.len() as u64;
                        this.last_data = Instant::now();
                    }
                    return Poll::Ready(Some(Ok(f)));
                }
                Poll::Ready(Some(Err(_))) => {
                    this.inner = None; // 源断了：若救援在途继续等，否则截断
                    continue;
                }
                Poll::Ready(None) => {
                    this.done = true;
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    // 静默判阻塞：阈值 = 独立固定值 RESCUE_QUIET（完全无数据
                    // 3s 才算冻结）。关键：真冻结时底层 body 不再唤醒 waker，
                    // 若只在这里读 elapsed() 就永远等不到下一次 poll。必须挂
                    // 一个 Sleep 到点自唤醒，检测才有机会执行。deadline 随每
                    // 次数据到达前移。
                    let fired = this.timer.poll(cx, this.last_data, RESCUE_QUIET);
                    if !this.done
                        && this.rescue.is_none()
                        && this.rescue_fails < RESCUE_MAX_ATTEMPTS
                        && fired
                        && this.last_data.elapsed() >= RESCUE_QUIET
                    {
                        this.triggered_at = Some(this.delivered);
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        let ctx = this.ctx.clone();
                        let src = this.src.clone();
                        let delivered = this.delivered;
                        tokio::spawn(async move {
                            let r = rescue_run(&ctx, &src, delivered).await;
                            let _ = tx.send(r);
                        });
                        this.rescue = Some(rx);
                        (this.ctx.log)(&format!(
                            "[下载门] {} 通道 {} 静默 {:?}, 判阻塞, 拨救援通道",
                            this.ctx.label,
                            this.src.label(),
                            this.last_data.elapsed()
                        ));
                    }
                    if this.inner.is_none() {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match &self.inner {
            Some(b) => b.size_hint(),
            None => http_body::SizeHint::default(),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.failed
    }
}

/// 救援执行：取/拨救援通道 → 按已交付字节发续传 Range → 校验对齐 → 交回响应体。
async fn rescue_run(
    ctx: &RescueCtx,
    src: &Channel,
    delivered: u64,
) -> Result<(Channel, BoxBody), String> {
    let rc = rescue_channel_for(src, &ctx.chain_host, &ctx.log).await?;
    let range_val = continuation_range(ctx.range_start, delivered, ctx.range_end)?;
    let mut b = hyper::Request::builder().method(ctx.method.clone());
    for (k, v) in &ctx.headers {
        b = b.header(k, v);
    }
    let mut req = b
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())?;
    req.headers_mut().remove("range");
    let hv = http::HeaderValue::from_str(&range_val).map_err(|e| e.to_string())?;
    req.headers_mut().insert("range", hv);
    let fut = channel_fetch_one(&rc, &req, &ctx.key, &ctx.log);
    let (resp, _) = tokio::time::timeout(RESCUE_HEAD_BUDGET, fut)
        .await
        .map_err(|_| "救援续传请求超时".to_string())??;
    if let Some(e) = content_range_mismatch(resp.headers(), ctx.range_start + delivered, ctx.range_end, ctx.total) {
        return Err(e);
    }
    let (_, body) = resp.into_parts();
    Ok((rc, body))
}

/// 救援通道共享池：按源通道 id 记一次拨号结果，同源多流共用一条救援通道。
fn rescue_pool() -> &'static tokio::sync::Mutex<HashMap<u64, Channel>> {
    static R: OnceLock<tokio::sync::Mutex<HashMap<u64, Channel>>> = OnceLock::new();
    R.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

/// 救援通道：同源已有现成的直接用；没有就并发发车先建先用。
async fn rescue_channel_for(src: &Channel, chain_host: &str, log: &LogFn) -> Result<Channel, String> {
    if let Some(ch) = rescue_pool().lock().await.get(&src.up.id) {
        return Ok(ch.clone());
    }
    let ch = fast_dial_channel(chain_host, log).await?;
    let mut g = rescue_pool().lock().await;
    if g.len() >= 64 {
        g.clear();
    }
    Ok(g.entry(src.up.id).or_insert(ch).clone())
}

/// 救援拨号：并发发车（全链镜像 + 一条直连），先建先用；窗内全灭算失败。
/// 晚建成的通道已入镜像池（mirror_channel 先 store 后回报），不浪费。
async fn fast_dial_channel(chain_host: &str, log: &LogFn) -> Result<Channel, String> {
    let chain = mirror::mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(chain.len() + 1);
    for m in &chain {
        let m = m.clone();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_channel(m, log2, tx2));
    }
    {
        let host = chain_host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let _ = tx2.send(direct_channel(&host, &log2).await).await;
        });
    }
    drop(tx);
    let deadline = Instant::now() + RESCUE_DIAL_WINDOW;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => return Ok(ch),
            Ok(Some(Err(_))) => continue,
            _ => break,
        }
    }
    Err(format!("救援通道拨号全灭({chain_host})"))
}

/// 续传 Range 值：绝对起点 = 原起点 + 已交付；终点沿用原区间（无则开区间）。
fn continuation_range(
    range_start: u64,
    delivered: u64,
    range_end: Option<u64>,
) -> Result<String, String> {
    let start = range_start + delivered;
    match range_end {
        Some(e) if e >= start => Ok(format!("bytes={start}-{e}")),
        Some(_) => Err("续传起点越界".into()),
        None => Ok(format!("bytes={start}-")),
    }
}

/// "bytes=A-B" / "bytes=A-" → (A, Some(B)/None)；后缀或多段范围返回 None。
fn parse_range(v: &str) -> Option<(u64, Option<u64>)> {
    let rest = v.trim().strip_prefix("bytes")?.trim_start().strip_prefix('=')?.trim();
    if rest.contains(',') {
        return None;
    }
    let (a, b) = rest.split_once('-')?;
    let a = a.trim().parse::<u64>().ok()?;
    let bt = b.trim();
    let b = if bt.is_empty() {
        None
    } else {
        Some(bt.parse::<u64>().ok()?)
    };
    Some((a, b))
}

/// Content-Range "bytes S-E/T"（或 "bytes */T"；`=` 与空格分隔都认）解析。
fn parse_content_range(v: &str) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    let rest = v
        .trim()
        .strip_prefix("bytes")?
        .trim_start()
        .trim_start_matches('=')
        .trim();
    let (range, total) = rest.split_once('/')?;
    let total = total.trim().parse::<u64>().ok();
    if range.trim() == "*" {
        return Some((None, None, total));
    }
    let (s, e) = range.trim().split_once('-')?;
    Some((
        s.trim().parse::<u64>().ok(),
        e.trim().parse::<u64>().ok(),
        total,
    ))
}

/// 续传响应对齐校验：起点必须等于续传请求起点；终点/总长有据可查时必须一致。
/// 无 Content-Range 时不在此拦（起点对齐已由刀口校验兜住）。
fn content_range_mismatch(
    headers: &http::HeaderMap,
    want_start: u64,
    want_end: Option<u64>,
    want_total: Option<u64>,
) -> Option<String> {
    let Some(cr) = headers.get("content-range").and_then(|v| v.to_str().ok()) else {
        return None;
    };
    let Some((s, e, t)) = parse_content_range(cr) else {
        return Some(format!("Content-Range 无法解析: {cr}"));
    };
    if s != Some(want_start) {
        return Some(format!("Content-Range 起点 {s:?} != 续传起点 {want_start}"));
    }
    if let (Some(we), Some(re)) = (want_end, e) {
        if we != re {
            return Some(format!("Content-Range 终点 {re} != 原区间终点 {we}"));
        }
    }
    if let (Some(wt), Some(rt)) = (want_total, t) {
        if wt != rt {
            return Some(format!("Content-Range 总长 {rt} != 原对象总长 {wt}"));
        }
    }
    None
}
