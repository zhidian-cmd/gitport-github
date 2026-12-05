//! download：带 Range 请求的下载门——首片竞速开场测速，后续片 ECT 调度派发。
//! 积木各司其职：range(尺子) registry(登记) rack(户口本) speedman(测速)
//! wire(发报) mirror(手册) legs(车队) dispatch(调度台)；本文件只做编排。
//! 首片：每来源建首条通道（5s 窗到点不等），第一片 URL 全通道竞速，
//! 响应头最先到的立刻交付客户端，其余不掐、继续拉 1s（速度全测到）才掐。
//! 后续片：调度台 ECT 裁决——空闲按号领用 / 忙碌排队等回执 / 新建赢才建；
//! 失败换腿重派，供数方流完自动服务排队片。资格判定在总机
//! （wants：GET + 认得的 Range）；无 Range 整拉走总机普通通道。

pub(crate) mod download_picker;
pub(crate) mod mirror;
mod legs;
mod range;
mod registry;
mod speedman;
mod wire;
mod dispatch;
pub(crate) mod merge;
pub(crate) mod rack;

pub(crate) use mirror::discover_template;
/// Range 尺子唯一实现的总机出口（资格判定 wants 在用）。
pub(in crate::server::mitm) use range::parse_range;
#[cfg(test)]
#[path = "../../../tests/server/mitm/download.rs"]
mod tests;

use crate::server::protocol::{self, BoxBody};
use crate::util::LogFn;
use bytes::Bytes;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use download_picker as picker;
use range::{content_range_mismatch, continuation_range, parse_content_range};
use wire::LegFail;

/// 无数据满 3s 判冻结。
const RESCUE_QUIET: Duration = Duration::from_secs(3);
/// 救援连续失败 3 次放弃。
const RESCUE_MAX_ATTEMPTS: u32 = 3;
/// 救援续传请求预算。
const RESCUE_HEAD_BUDGET: Duration = Duration::from_secs(6);
/// 首片竞速收割窗：8s 内必有赢家（每腿头预算 5s，含跟跳的极慢腿由任务自收尾）。
const RACE_WINDOW: Duration = Duration::from_secs(8);
/// 输家排空窗：赢家交付后其余腿继续拉这么久（速度全测到）才掐。
const DRAIN_WINDOW: Duration = Duration::from_secs(1);
/// 总长未知时 open-ended 片的估计字节（ECT 排程用，只影响派发不影响正确性）。
const SLICE_DEFAULT: u64 = 4 * 1024 * 1024;
/// 后续片派发失败换腿重试上限（初次 + 2 次重试）。
const DISPATCH_RETRIES: u32 = 2;
/// 会话兜底收尸的闲置线：无完成信号的残局（取消/拖动）超过这么久无活动就清。
const IDLE_REAP: Duration = Duration::from_secs(10);

/// 会话收尸：退光该 URL 全部通道、清注册表与速度账（三处同清）。
/// 供数中的场子不该进来（调用方负责活性复核）。
fn reap_session(url: &str) {
    rack::evict(url);
    registry::retire(url);
    speedman::forget(url);
}

/// 片交付完结算：把本片区间记进覆盖账；盖满 [0,总长) = 下载事件完成，
/// 当场收尸（会话全销毁，零等待零猜测）。区间终点 open-ended 用总长截尾，
/// 总长未知记不了账（只能走兜底）。
fn settle_cover(
    url: &str,
    label: &str,
    range_start: u64,
    range_end: Option<u64>,
    total: Option<u64>,
    log: &LogFn,
) {
    let end = match range_end {
        Some(e) => Some(e),
        None => total.map(|t| t.saturating_sub(1)),
    };
    let Some(end) = end else { return };
    if registry::note_delivered(url, range_start, end) {
        (log)(&format!("[下载门] {label} 交付覆盖已满, 下载完成, 会话收尸"));
        reap_session(url);
    }
}

/// 兜底收尸：注册表里超时无活动且无供数的会话清掉——管取消/拖动这类
/// 没有完成信号的残局。供数中的场子（长片慢拉）touched 旧但活跃，复核跳过。
fn reap_idle_sessions() {
    for url in registry::stale_sessions(IDLE_REAP) {
        if rack::has_busy(&url) {
            continue;
        }
        reap_session(&url);
    }
}

/// 同资产并发分片共享一次建连+优选，谁先进门谁操盘。
fn gates() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static G: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    G.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 下载域清单（硬编码，与资产域/缓存判定同风格：行为与 URL 形状强绑定，
/// 不住路由表）。与 seeds.json 原 download 段一致。
pub(crate) const DOWNLOAD_HOSTS: [&str; 6] = [
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "media.githubusercontent.com",
];

/// host 是否下载域（host 级判定）。机器人 host_class 回退分类在用
/// （下载域拨号文案区分），下载门资格判定已不看域名。
pub(crate) fn is_download_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    DOWNLOAD_HOSTS.contains(&h.as_str())
}

/// 门入口：注册表首次登记 = 首片（建队竞速开场）；后续片走 ECT 调度派发。
pub(in crate::server::mitm) async fn enter(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    _info: &super::UpstreamInfo,
) -> Option<hyper::Response<BoxBody>> {
    // 进门顺手兜底收尸（超时无活动且无供数的残局会话）。
    reap_idle_sessions();
    let path = super::path_of(out.uri());
    // 镜像链归属域（release 路径归 release-assets，其余归本身），建腿发车用。
    let chain_host = mirror::mirror_chain_host(host, &path);
    // 通道名：剥 Range 的初始 URL。
    let key = format!("https://{host}{path}");

    if registry::register(&key, None) {
        return Some(first_slice_race(log, out, host, &path, &key, &chain_host).await);
    }
    Some(dispatch_slice(log, out, host, &path, &key, &chain_host).await)
}

/// 首片：gate 护编排 → 每来源建首条通道（5s 窗到点不等）→ 整批入架全领 →
/// 竞速：第一片 URL 发每条通道，响应头最先到的立刻交付，其余不掐、
/// 继续拉 1s（速度全测到）才掐。
async fn first_slice_race(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    key: &str,
    chain_host: &str,
) -> hyper::Response<BoxBody> {
    // 同资产并发分片只建一次队。
    let gate = {
        let mut g = gates().lock().unwrap();
        g.entry(key.to_string()).or_default().clone()
    };
    let _g = gate.lock().await;
    // 等锁期间别的请求已组织过竞速：转后续片调度。
    if registry::raced(key) {
        return dispatch_slice(log, out, host, path, key, chain_host).await;
    }

    // 建队：每来源一条，5s 窗到点不等。
    let built = legs::first_legs(key, host, chain_host, log).await;
    registry::mark_raced(key);
    if built.is_empty() {
        (log)(&format!("[下载门] {host}{path} 首队建腿全灭(5s 窗), 直接失败"));
        return super::plain_502();
    }
    let names: Vec<&str> = built.iter().map(|c| c.label()).collect();
    (log)(&format!(
        "[下载门] {host}{path} 首队建成 {} 条({}), 竞速开场",
        built.len(),
        names.join("/")
    ));
    // 整批入架（慢腿不淘汰，座次由调度台 ECT 定）再全领上场。
    picker::stock_put(key, built);
    let chans = picker::take(key, usize::MAX);

    // 竞速：每条通道一个任务发第一片；响应头最先到的 try_send 占住赢家席。
    let (win_tx, mut win_rx) = tokio::sync::mpsc::channel(1);
    for ch in chans {
        let Ok(req) = wire::request_for_url(out, key) else { continue };
        let tx = win_tx.clone();
        let key2 = key.to_string();
        let log2 = log.clone();
        tokio::spawn(async move {
            let mut ch = ch;
            let label = ch.label().to_string();
            let t0 = Instant::now();
            match wire::fetch_on_chan(&mut ch, &req, &key2, &log2).await {
                Ok((resp, resolved)) => {
                    let ttfb = t0.elapsed();
                    match tx.try_send((ch, resp, resolved, ttfb)) {
                        Ok(()) => {} // 我赢：通道与响应交门交付
                        Err(tokio::sync::mpsc::error::TrySendError::Full((ch, mut resp, _, _))) => {
                            // 我输：不掐、继续拉 1s 测速再掐。
                            let (id, counter) = (ch.id, ch.counter.clone());
                            drain_for_speed(resp.body_mut(), &counter, &log2, &label).await;
                            drop(ch);
                            picker::retire(&key2, id);
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed((ch, mut resp, _, _))) => {
                            // 门已收场（极慢腿到头太晚）：照样排空测速再掐。
                            let (id, counter) = (ch.id, ch.counter.clone());
                            drain_for_speed(resp.body_mut(), &counter, &log2, &label).await;
                            drop(ch);
                            picker::retire(&key2, id);
                        }
                    }
                }
                Err(LegFail::Kick(url)) => {
                    // 甩单回答：记账学真源；真源缺通道就建一条入架待命
                    // （竞速有别的腿在跑，这片不缺腿，不接手重发）。
                    let label = ch.label().to_string();
                    if let Some(new_ch) = note_kick_build(&key2, &label, &url, &log2).await {
                        rack::register_channel(&key2, new_ch);
                    }
                    picker::retire(&key2, ch.id);
                    drop(ch);
                }
                Err(LegFail::Dead(_)) => {
                    // 死腿：户口除名，连接随 Drop 断连。
                    picker::retire(&key2, ch.id);
                    drop(ch);
                }
            }
        });
    }
    drop(win_tx);

    // 收割赢家：窗内到点不等；全灭 502（慢腿任务各自排空收尾）。
    let deadline = Instant::now() + RACE_WINDOW;
    let (mut win_ch, resp, resolved, ttfb) = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            (log)(&format!("[下载门] {host}{path} 竞速窗到点无赢家, 直接失败"));
            return super::plain_502();
        }
        match tokio::time::timeout(left, win_rx.recv()).await {
            Ok(Some(w)) => break w,
            Ok(None) => {
                (log)(&format!("[下载门] {host}{path} 竞速全腿死, 直接失败"));
                return super::plain_502();
            }
            Err(_) => return super::plain_502(),
        }
    };
    (log)(&format!(
        "[下载门] {host}{path} 竞速赢家 {} 首字节 {:?}",
        win_ch.label(),
        ttfb
    ));
    rack::set_ramp(key, win_ch.id, ttfb);
    if let Some(url) = resolved {
        win_ch.resolved = Some(url);
    }
    wrap_rescuable(resp, win_ch, key, out, chain_host, log, host, path)
}

/// 输家排空：继续拉手里的体（字节记交付计数供助手测速），窗到掐断；返回拉到的字节数。
async fn drain_for_speed(body: &mut BoxBody, counter: &AtomicU64, log: &LogFn, label: &str) -> u64 {
    let deadline = Instant::now() + DRAIN_WINDOW;
    let mut got = 0u64;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, http_body_util::BodyExt::frame(body)).await {
            Ok(Some(Ok(f))) => {
                let len = f.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                counter.fetch_add(len, Ordering::Relaxed);
                got += len;
            }
            _ => break, // 流完/出错/到窗
        }
    }
    (log)(&format!("[下载门] {label} 输家排空 {got}B 记速, 掐"));
    got
}

/// 甩单护栏：只跟 https、拒裸 IP（含十进制变体）、拒带端口、拒本机/内网域名。
/// 通过返回归一 origin（https://域名），不合规返回 None。
fn kick_origin(kick_url: &str) -> Option<String> {
    let rest = kick_url.strip_prefix("https://")?;
    let host = rest.split('/').next()?;
    // 带端口或 IPv6 字面量一律不跟（镜像恒 443；IPv6 多为内网形态）。
    if host.contains(':') {
        return None;
    }
    let h = host.to_lowercase();
    // 裸 IP（点分/十进制变体全无字母）不跟。
    if !h.is_empty() && h.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    // 本机/内网域名不跟。
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
    {
        return None;
    }
    Some(format!("https://{h}"))
}

/// 甩单处理：记账（甩单源出局 + 真源登记；已出局不回炉、已有通道不重复）。
/// 真源缺通道时建一条交回，入架方式（待命/即开工）归调用方定；
/// 护栏拒/建腿失败/无需建 = None。
async fn note_kick_build(
    key: &str,
    kicked_source: &str,
    kick_url: &str,
    log: &LogFn,
) -> Option<picker::Channel> {
    (log)(&format!("[下载门] 甩单记账: {kicked_source} -> {kick_url}"));
    rack::mark_kicked(key, kicked_source);
    let Some(origin) = kick_origin(kick_url) else {
        (log)(&format!("[下载门] 甩单目标 {kick_url} 不合规(非 https/裸 IP/内网), 不跟"));
        return None;
    };
    if rack::source_kicked(key, &origin) {
        return None; // 甩单环：真源也出过局，不再回炉
    }
    rack::note_jump_source(key, &origin);
    if rack::has_source_chan(key, &origin) {
        return None; // 真源已有通道，记账即止
    }
    match legs::single_leg(key, &origin, "", log).await {
        Some(ch) => Some(ch),
        None => None,
    }
}

/// 后续片：调度台 ECT 裁决——空闲按号领用 / 忙碌排队等回执 / 新建赢才建；
/// 失败换腿重派，全败兜底再建首队。
async fn dispatch_slice(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    key: &str,
    chain_host: &str,
) -> hyper::Response<BoxBody> {
    // 片字节：Range 区间长（open-ended 用总长截尾，总长未知按估计值）。
    let req_range = out.headers().get("range").and_then(|v| v.to_str().ok());
    let (range_start, range_end) = req_range.and_then(parse_range).unwrap_or((0, None));
    let slice_bytes = match range_end {
        Some(end) => end.saturating_sub(range_start).saturating_add(1),
        None => registry::total_of(key)
            .map(|t| t.saturating_sub(range_start))
            .filter(|n| *n > 0)
            .unwrap_or(SLICE_DEFAULT),
    };
    // 候选来源全集：镜像链 + 直连。
    let mut sources: Vec<String> = mirror::mirror_chain(chain_host);
    sources.push("直连".to_string());
    let src_refs: Vec<&str> = sources.iter().map(String::as_str).collect();

    for _ in 0..=DISPATCH_RETRIES {
        let cands = rack::candidates(key, &src_refs);
        let Some(win) = dispatch::pick(&cands, slice_bytes) else { break };
        let resp = match win.chan_id {
            Some(id) if !win.busy => {
                // 空闲：按号领用（被并发领走 = None，重挑）。
                let Some(mut ch) = rack::take_id(key, id) else { continue };
                match wire::fetch_on_chan(&mut ch, out, key, log).await {
                    Ok((resp, resolved)) => {
                        if let Some(url) = resolved {
                            ch.resolved = Some(url);
                        }
                        return wrap_rescuable(resp, ch, key, out, chain_host, log, host, path);
                    }
                    Err(LegFail::Kick(url)) => {
                        // 甩单：旧源出局，真源建腿即开工重发同一请求（每腿只跟一次甩单）。
                        let label = ch.label().to_string();
                        picker::retire(key, ch.id);
                        drop(ch);
                        if let Some(mut new_ch) = note_kick_build(key, &label, &url, log).await {
                            rack::register_busy(key, &new_ch);
                            match wire::fetch_on_chan(&mut new_ch, out, key, log).await {
                                Ok((resp, resolved)) => {
                                    if let Some(url) = resolved {
                                        new_ch.resolved = Some(url);
                                    }
                                    return wrap_rescuable(
                                        resp,
                                        new_ch,
                                        key,
                                        out,
                                        chain_host,
                                        log,
                                        host,
                                        path,
                                    );
                                }
                                Err(_) => {
                                    picker::retire(key, new_ch.id);
                                }
                            }
                        }
                        continue;
                    }
                    Err(e) => {
                        (log)(&format!(
                            "[下载门] {host}{path} 通道 {} 失效({e}), 换腿重派",
                            ch.label()
                        ));
                        picker::retire(key, ch.id);
                        drop(ch);
                        continue;
                    }
                }
            }
            Some(id) => {
                // 忙碌：排队领回执（回执断 = 供数方没了，换腿重派）。
                let (tx, rx) = tokio::sync::oneshot::channel();
                let Ok(req) = wire::request_for_url(out, key) else { break };
                if !rack::enqueue(key, id, rack::SliceJob { req, tx, bytes: slice_bytes }) {
                    continue;
                }
                (log)(&format!(
                    "[下载门] {host}{path} 片排队进通道 #{id} ({slice_bytes}B)"
                ));
                match rx.await {
                    Ok(resp) => resp, // 计数体随响应走：连接归计数体收尾
                    Err(_) => continue,
                }
            }
            None => {
                // 新建：赢才建，建腿 + 入架即开工。
                let Some(mut ch) = legs::single_leg(key, &win.source, host, log).await else {
                    continue;
                };
                rack::register_busy(key, &ch);
                (log)(&format!(
                    "[下载门] {host}{path} 新建 {} 通道 #{} 上场",
                    ch.label(),
                    ch.id
                ));
                match wire::fetch_on_chan(&mut ch, out, key, log).await {
                    Ok((resp, resolved)) => {
                        if let Some(url) = resolved {
                            ch.resolved = Some(url);
                        }
                        return wrap_rescuable(resp, ch, key, out, chain_host, log, host, path);
                    }
                    Err(LegFail::Kick(url)) => {
                        // 甩单：旧源出局，真源建腿即开工重发同一请求（每腿只跟一次甩单）。
                        let label = ch.label().to_string();
                        picker::retire(key, ch.id);
                        drop(ch);
                        if let Some(mut new_ch) = note_kick_build(key, &label, &url, log).await {
                            rack::register_busy(key, &new_ch);
                            match wire::fetch_on_chan(&mut new_ch, out, key, log).await {
                                Ok((resp, resolved)) => {
                                    if let Some(url) = resolved {
                                        new_ch.resolved = Some(url);
                                    }
                                    return wrap_rescuable(
                                        resp,
                                        new_ch,
                                        key,
                                        out,
                                        chain_host,
                                        log,
                                        host,
                                        path,
                                    );
                                }
                                Err(_) => {
                                    picker::retire(key, new_ch.id);
                                }
                            }
                        }
                        continue;
                    }
                    Err(e) => {
                        (log)(&format!(
                            "[下载门] {host}{path} 新建通道失效({e}), 换腿重派"
                        ));
                        picker::retire(key, ch.id);
                        drop(ch);
                        continue;
                    }
                }
            }
        };
        return resp;
    }
    // 兜底：全败再建一次首队，建成直接上场一条；全灭 502。
    let built = legs::first_legs(key, host, chain_host, log).await;
    picker::stock_put(key, built);
    if let Some(mut ch) = picker::take(key, 1).into_iter().next() {
        match wire::fetch_on_chan(&mut ch, out, key, log).await {
            Ok((resp, resolved)) => {
                if let Some(url) = resolved {
                    ch.resolved = Some(url);
                }
                return wrap_rescuable(resp, ch, key, out, chain_host, log, host, path);
            }
            Err(LegFail::Kick(url)) => {
                // 兜底也撞甩单：记账让后续请求避开，本次放弃。
                let label = ch.label().to_string();
                picker::retire(key, ch.id);
                if let Some(new_ch) = note_kick_build(key, &label, &url, log).await {
                    picker::retire(key, new_ch.id);
                }
            }
            Err(e) => {
                (log)(&format!("[下载门] {host}{path} 兜底通道失效({e}), 放弃"));
                picker::retire(key, ch.id);
            }
        }
    } else {
        (log)(&format!("[下载门] {host}{path} 兜底建队全灭, 直接失败"));
    }
    super::plain_502()
}

/// 响应头里的整对象总长：Content-Range 尾段优先，退而 Content-Length。
fn resp_total(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range)
        .and_then(|(_, _, t)| t)
        .or_else(|| {
            headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
        })
}


/// 冻结救援共享的只读参数。
struct RescueCtx {
    /// 资产键，兼续传请求的直连起点。
    key: String,
    /// 头快照，续传按原样重放。
    method: http::Method,
    headers: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
    range_start: u64,
    range_end: Option<u64>,
    total: Option<u64>,
    chain_host: String,
    label: String,
    log: LogFn,
}

/// 响应包看门狗：非 200/206 或范围不可解析的原样返回不包。
#[allow(clippy::too_many_arguments)]
fn wrap_rescuable(
    resp: hyper::Response<BoxBody>,
    src: picker::Channel,
    key: &str,
    out: &hyper::Request<BoxBody>,
    chain_host: &str,
    log: &LogFn,
    host: &str,
    path: &str,
) -> hyper::Response<BoxBody> {
    if picker::no_body_resp(&resp) {
        return resp;
    }
    let st = resp.status();
    if st != http::StatusCode::OK && st != http::StatusCode::PARTIAL_CONTENT {
        return resp;
    }
    // 原请求区间：wants 已保证有认得的 Range，此分支理论不可达，真到达不包原样回。
    let Some(req_range) = out.headers().get("range").and_then(|v| v.to_str().ok()) else {
        return resp;
    };
    let Some((range_start, range_end)) = parse_range(req_range) else {
        return resp;
    };
    // 整对象总长：206 取 Content-Range 尾段，200 取 Content-Length；顺手补记注册表。
    let total = resp_total(resp.headers());
    if let Some(t) = total {
        registry::note_total(key, t);
    }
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
    let wd = Watchdog::new(body, src, ctx);
    hyper::Response::from_parts(parts, BoxBody::new(wd))
}

/// 静默自唤醒定时器：冻结时底层 body 不再唤醒 waker，靠它到点主动唤醒判阻塞。
struct QuietTimer {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl QuietTimer {
    fn new() -> Self {
        Self { sleep: None }
    }

    /// 注册唤醒并返回静默是否满阈值；deadline 随 last_data 前移重建。
    fn poll(&mut self, cx: &mut Context<'_>, last_data: Instant, threshold: Duration) -> bool {
        let deadline = tokio::time::Instant::from_std(last_data) + threshold;
        match self.sleep.as_mut() {
            Some(t) if t.deadline() == deadline => {}
            _ => self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
        }
        self.sleep.as_mut().unwrap().as_mut().poll(cx).is_ready()
    }
}

/// 当前供数源。
enum Source {
    /// 直读体（1:1 读写）；ch = None 表示已被杀。
    Live {
        body: BoxBody,
        ch: Option<picker::Channel>,
    },
}

/// 供数一步的结局：返回 Pending / 完结 / 杀源重救。
enum Act {
    Wait,
    /// 源死亡，杀源触发救援。
    Rescue,
    /// 自然完结。
    Finish,
}

/// 看门狗响应体：冻结 3s 或源流报错就换通道续传拼接，救援连败 3 次截断。
struct Watchdog {
    source: Source,
    /// 源已死标记：等救援结果，救援没了才截断。
    dead: bool,
    rescue: Option<tokio::sync::oneshot::Receiver<Result<(picker::Channel, BoxBody), String>>>,
    /// 触发救援时的 delivered 快照：对比判"原源已复活"。
    triggered_at: Option<u64>,
    delivered: u64,
    last_data: Instant,
    /// 静默判阻塞自唤醒定时器。
    timer: QuietTimer,
    rescue_fails: u32,
    done: bool,
    failed: bool,
    ctx: Arc<RescueCtx>,
}

impl Watchdog {
    fn new(body: BoxBody, src: picker::Channel, ctx: Arc<RescueCtx>) -> Self {
        Self {
            source: Source::Live { body, ch: Some(src) },
            dead: false,
            rescue: None,
            triggered_at: None,
            delivered: 0,
            last_data: Instant::now(),
            timer: QuietTimer::new(),
            rescue_fails: 0,
            done: false,
            failed: false,
            ctx,
        }
    }

    /// 当前源是否还活着（能供数）。
    fn source_alive(&self) -> bool {
        !self.dead
    }

    /// 杀掉当前源：通道销毁（Drop 断连）+ 户口除名；源标记为死。
    fn kill_current(&mut self) {
        let Source::Live { body, ch } = std::mem::replace(
            &mut self.source,
            Source::Live { body: protocol::empty_body(), ch: None },
        );
        drop(body);
        if let Some(c) = &ch {
            picker::retire(&self.ctx.key, c.id);
        }
        drop(ch);
        self.dead = true;
    }

    /// 立即救援（源流报错/并行段中断，不等静默）。
    fn spawn_rescue_now(&mut self) {
        if self.rescue.is_some() || self.done || self.failed {
            return;
        }
        if self.rescue_fails >= RESCUE_MAX_ATTEMPTS {
            return;
        }
        self.triggered_at = Some(self.delivered);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let ctx = self.ctx.clone();
        let delivered = self.delivered;
        tokio::spawn(async move {
            match rescue_run(&ctx, delivered).await {
                Ok((rc, body)) => {
                    let id = rc.id;
                    if tx.send(Ok((rc, body))).is_err() {
                        // 看门狗已没了：户口除名，连接随 Drop 断连。
                        picker::retire(&ctx.key, id);
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                }
            }
        });
        self.rescue = Some(rx);
    }

    /// 截断收场：日志 + 标记 failed，调用方返回错误帧（客户端断点续传兜底）。
    fn truncate(&mut self, msg: String) -> Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        self.failed = true;
        (self.ctx.log)(&format!(
            "[下载门] {} {msg}, 响应截断交客户端断点续传",
            self.ctx.label
        ));
        Poll::Ready(Some(Err(std::io::Error::other("下载门源中断"))))
    }

    fn source_label(&self) -> &str {
        match &self.source {
            Source::Live { ch: Some(c), .. } => c.label(),
            _ => "?",
        }
    }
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
            // ── 1) 救援结果结算 ──
            if let Some(rx) = this.rescue.as_mut() {
                match Pin::new(rx).poll(cx) {
                    Poll::Ready(Ok(Ok((rch, body)))) => {
                        this.rescue = None;
                        if this.triggered_at == Some(this.delivered) {
                            (this.ctx.log)(&format!(
                                "[下载门] {} 源静默未解, 救援通道 {} 从字节 {} 接管",
                                this.ctx.label,
                                rch.label(),
                                this.delivered
                            ));
                            this.kill_current();
                            this.source = Source::Live { body, ch: Some(rch) };
                            this.dead = false;
                            this.triggered_at = None;
                        } else {
                            (this.ctx.log)(&format!(
                                "[下载门] {} 原源已恢复出数据, 救援作废",
                                this.ctx.label
                            ));
                            drop(body);
                            picker::retire(&this.ctx.key, rch.id);
                            drop(rch);
                            if !this.source_alive() {
                                return this.truncate("源中断且救援作废".into());
                            }
                        }
                    }
                    Poll::Ready(Ok(Err(e))) => {
                        this.rescue = None;
                        if !this.source_alive() {
                            return this.truncate(format!("救援失败({e})"));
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
                        if !this.source_alive() {
                            return this.truncate("救援任务消失".into());
                        }
                        this.rescue_fails += 1;
                    }
                    Poll::Pending => {}
                }
            }
            // ── 2) 源死且无救援在途 → 截断 ──
            if !this.source_alive() {
                if this.rescue.is_some() {
                    return Poll::Pending;
                }
                return this.truncate("源中断".into());
            }
            // ── 3) 供数（不调用 &mut self 方法，靠 Act 在循环层执行）──
            let act = match &mut this.source {
                Source::Live { body, ch } => match Pin::new(body).poll_frame(cx) {
                    Poll::Ready(Some(Ok(f))) => {
                        let len = f.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                        this.delivered += len;
                        this.last_data = Instant::now();
                        // 供数计数进户口行共享计数器（智能助手盯这个测速）。
                        if let Some(c) = ch {
                            c.counter.fetch_add(len, Ordering::Relaxed);
                        }
                        return Poll::Ready(Some(Ok(f)));
                    }
                    Poll::Ready(Some(Err(_))) => {
                        // 源流报错：杀源立即救援（流都断了，不等 3s 静默）。
                        Act::Rescue
                    }
                    Poll::Ready(None) => {
                        // 片交付完：先记覆盖账（盖满=下载完成，当场收尸），再决定连接去向。
                        settle_cover(
                            &this.ctx.key,
                            &this.ctx.label,
                            this.ctx.range_start,
                            this.ctx.range_end,
                            this.ctx.total,
                            &this.ctx.log,
                        );
                        // 自然完结：先看队列有没有排队的片，有就原地续命服务
                        // （连接移交排队片）；没有才归架待命。
                        if let Some(c) = ch.take() {
                            match rack::dequeue(&this.ctx.key, c.id) {
                                Some(job) => {
                                    let key2 = this.ctx.key.clone();
                                    let log2 = this.ctx.log.clone();
                                    tokio::spawn(serve_queued(key2, c, job, log2));
                                    // 不 restock：连接跟着排队片走了。
                                }
                                None => picker::restock(&this.ctx.key, c),
                            }
                        }
                        Act::Finish
                    }
                    Poll::Pending => {
                        // 静默判阻塞（自唤醒定时器注册 waker）。
                        let quiet_fired = this.timer.poll(cx, this.last_data, RESCUE_QUIET);
                        if quiet_fired
                            && this.last_data.elapsed() >= RESCUE_QUIET
                            && this.rescue.is_none()
                            && this.rescue_fails < RESCUE_MAX_ATTEMPTS
                            && !this.done
                        {
                            this.triggered_at = Some(this.delivered);
                            let label = this.source_label().to_string();
                            (this.ctx.log)(&format!(
                                "[下载门] {} 通道 {label} 静默 {:?}, 判阻塞, 拨救援通道",
                                this.ctx.label,
                                this.last_data.elapsed()
                            ));
                            Act::Rescue
                        } else {
                            Act::Wait
                        }
                    }
                },
            };
            match act {
                Act::Wait => return Poll::Pending,
                Act::Finish => {
                    this.done = true;
                    return Poll::Ready(None);
                }
                Act::Rescue => {
                    this.kill_current();
                    this.spawn_rescue_now();
                    if this.rescue.is_none() {
                        // 救援不可用（次数封顶）：截断。
                        return this.truncate("源中断且救援已放弃".into());
                    }
                    continue;
                }
            }
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match &self.source {
            Source::Live { body, .. } => body.size_hint(),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done || self.failed
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        // 看门狗被弃：hyper 交付满 Content-Length 即弃体，未必 poll 到底层 None。
        // 按已交付量对照片长判"自然完结"——读满片长即上游体也读完、连接干净，
        // 归架复用；没读满即客户端中断，除名断连防幽灵行。
        let (_, ch) = match std::mem::replace(
            &mut self.source,
            Source::Live { body: protocol::empty_body(), ch: None },
        ) {
            Source::Live { body, ch } => {
                drop(body);
                ((), ch)
            }
        };
        let Some(c) = ch else { return };
        // 片长：闭区间长；open-ended 用总长截尾（总长未知则无法判完结，保守除名）。
        let slice_len = match self.ctx.range_end {
            Some(e) => Some(e.saturating_sub(self.ctx.range_start).saturating_add(1)),
            None => self.ctx.total.map(|t| t.saturating_sub(self.ctx.range_start)),
        };
        if slice_len.is_some_and(|len| self.delivered >= len) {
            // 读满 = 上游体也读完 = 片交付完：记覆盖账（盖满当场收尸）再归架。
            settle_cover(
                &self.ctx.key,
                &self.ctx.label,
                self.ctx.range_start,
                self.ctx.range_end,
                self.ctx.total,
                &self.ctx.log,
            );
            picker::restock(&self.ctx.key, c);
        } else {
            let id = c.id;
            drop(c);
            picker::retire(&self.ctx.key, id);
        }
    }
}

/// 供数方服务排队片：连接移交，在同一通道上发排队请求，响应包计数体交回；
/// 体流完连接归架，等待者中断则连接断、户口除名。
async fn serve_queued(key: String, mut ch: picker::Channel, job: rack::SliceJob, log: LogFn) {
    let label = ch.label().to_string();
    rack::note_task(&key, ch.id, job.bytes);
    match wire::fetch_on_chan(&mut ch, &job.req, &key, &log).await {
        Ok((resp, resolved)) => {
            if let Some(url) = resolved {
                ch.resolved = Some(url);
            }
            if picker::no_body_resp(&resp) {
                // 纯头响应无体可包：直接交回，连接归架。
                let _ = job.tx.send(resp);
                picker::restock(&key, ch);
                return;
            }
            let (parts, body) = resp.into_parts();
            // 排队片抄到的总长顺手补记注册表。
            let total = resp_total(&parts.headers);
            if let Some(t) = total {
                registry::note_total(&key, t);
            }
            // 本片请求区间（覆盖账记账用）与来源标识。
            let (q_start, q_end) = job
                .req
                .headers()
                .get("range")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_range)
                .unwrap_or((0, None));
            let ch_label = ch.label().to_string();
            let counted = CountingBody {
                inner: body,
                counter: ch.counter.clone(),
                key,
                ch: Some(ch),
                delivered: 0,
                // 206 响应的 Content-Length 即本片体长（完结判据）。
                expect: parts.headers.get(http::header::CONTENT_LENGTH).and_then(|v| {
                    v.to_str().ok().and_then(|v| v.parse::<u64>().ok())
                }),
                range_start: q_start,
                range_end: q_end,
                total,
                label: ch_label,
                log: log.clone(),
            };
            let _ = job.tx.send(hyper::Response::from_parts(parts, BoxBody::new(counted)));
        }
        Err(LegFail::Kick(url)) => {
            // 排队片遇甩单：只记账学真源（建成的入架待命），不转移请求——回执断交等待者重派。
            if let Some(new_ch) = note_kick_build(&key, &label, &url, &log).await {
                rack::register_channel(&key, new_ch);
            }
            let id = ch.id;
            (log)(&format!("[下载门] {label} 排队片遇甩单, 回执断交重派"));
            drop(job.tx); // 回执断：等待者换腿重派
            drop(ch); // 连接断
            picker::retire(&key, id);
        }
        Err(e) => {
            let id = ch.id;
            (log)(&format!("[下载门] {label} 排队片发送失败({e}), 回执断交重派"));
            drop(job.tx); // 回执断：等待者换腿重派
            drop(ch); // 连接断
            picker::retire(&key, id);
        }
    }
}

/// 排队片响应的计数体：供数字节记进通道交付计数（助手测速）；
/// 体流完连接归架；hyper 交付满即弃体（未必 poll 到 None），
/// 弃时按已交付量对照片长判完结——读满归架复用，没读满除名断连。
/// 片交付完同时记覆盖账（盖满=下载完成，当场收尸）。
struct CountingBody {
    inner: BoxBody,
    counter: Arc<AtomicU64>,
    key: String,
    ch: Option<picker::Channel>,
    delivered: u64,
    /// 本片体长（206 的 Content-Length）；未知则弃时保守除名。
    expect: Option<u64>,
    /// 本片请求区间（覆盖账记账用）。
    range_start: u64,
    range_end: Option<u64>,
    /// 片响应抄到的总长（open-ended 截尾用）。
    total: Option<u64>,
    /// 日志标识与口。
    label: String,
    log: LogFn,
}

impl CountingBody {
    /// 片交付完结算：记覆盖账；盖满当场收尸。
    fn settle(&self) {
        settle_cover(
            &self.key,
            &self.label,
            self.range_start,
            self.range_end,
            self.total,
            &self.log,
        );
    }
}

impl http_body::Body for CountingBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                let len = f.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                this.counter.fetch_add(len, Ordering::Relaxed);
                this.delivered += len;
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(None) => {
                // 片流完：记覆盖账（盖满当场收尸）；在途账随 restock 清零，连接归架待命。
                this.settle();
                if let Some(ch) = this.ch.take() {
                    picker::restock(&this.key, ch);
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.ch.is_none() || self.inner.is_end_stream()
    }
}

impl Drop for CountingBody {
    fn drop(&mut self) {
        // 中途被弃：读满片长 = 上游体读完、连接干净，记覆盖账（盖满收尸）后归架复用；没读满除名断连。
        if let Some(ch) = self.ch.take() {
            if self.expect.is_some_and(|len| self.delivered >= len) {
                self.settle();
                picker::restock(&self.key, ch);
            } else {
                let id = ch.id;
                drop(ch);
                picker::retire(&self.key, id);
            }
        }
    }
}

/// 救援执行：存货秒领或快拨新通道，按已交付字节发续传 Range，对齐校验后交回。
/// 救援通道失败即除名（try_spare 领的在架行若不除名会留 Busy 幽灵）。
async fn rescue_run(
    ctx: &RescueCtx,
    delivered: u64,
) -> Result<(picker::Channel, BoxBody), String> {
    let mut rc = match picker::try_spare(&ctx.key) {
        Some(ch) => ch,
        None => legs::fast_leg(&ctx.chain_host, &ctx.chain_host, &ctx.log).await?,
    };
    let range_val = match continuation_range(ctx.range_start, delivered, ctx.range_end) {
        Ok(v) => v,
        Err(e) => {
            picker::retire(&ctx.key, rc.id);
            return Err(e);
        }
    };
    let mut b = hyper::Request::builder().method(ctx.method.clone());
    for (k, v) in &ctx.headers {
        b = b.header(k, v);
    }
    let mut req = match b.body(protocol::empty_body()) {
        Ok(r) => r,
        Err(e) => {
            picker::retire(&ctx.key, rc.id);
            return Err(e.to_string());
        }
    };
    req.headers_mut().remove("range");
    let hv = match http::HeaderValue::from_str(&range_val) {
        Ok(v) => v,
        Err(e) => {
            picker::retire(&ctx.key, rc.id);
            return Err(e.to_string());
        }
    };
    req.headers_mut().insert("range", hv);
    let fut = wire::fetch_on_chan(&mut rc, &req, &ctx.key, &ctx.log);
    let (resp, resolved) = match tokio::time::timeout(RESCUE_HEAD_BUDGET, fut).await {
        Ok(Ok(v)) => v,
        Ok(Err(fail)) => {
            let id = rc.id;
            let label = rc.label().to_string();
            drop(rc);
            picker::retire(&ctx.key, id); // 救援通道作废除名（不入架的行本就不存在，无害）
            match fail {
                LegFail::Kick(url) => {
                    // 救援遇甩单：记账学真源（建成的入架待命），本次救援换腿重试。
                    if let Some(new_ch) = note_kick_build(&ctx.key, &label, &url, &ctx.log).await {
                        rack::register_channel(&ctx.key, new_ch);
                    }
                    return Err("救援通道甩单, 记账后换腿重试".to_string());
                }
                LegFail::Dead(e) => return Err(e),
            }
        }
        Err(_) => {
            let id = rc.id;
            drop(rc);
            picker::retire(&ctx.key, id); // 超时同样除名
            return Err("救援续传请求超时".to_string());
        }
    };
    if let Some(url) = resolved {
        rc.resolved = Some(url);
    }
    if let Some(e) = content_range_mismatch(resp.headers(), ctx.range_start + delivered, ctx.range_end, ctx.total) {
        picker::retire(&ctx.key, rc.id);
        return Err(e);
    }
    let (_, body) = resp.into_parts();
    Ok((rc, body))
}
