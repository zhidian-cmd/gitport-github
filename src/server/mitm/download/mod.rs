//! download：带 Range 请求的下载门——首片竞速开场测速，后续片 ECT 调度派发。
//! 积木各司其职：range(尺子) registry(登记) rack(户口本) speedman(测速)
//! wire(发报) mirror(手册) legs(车队) dispatch(调度台)；本文件只做编排。
//! 首片：每来源建首条通道（5s 窗到点不等），第一片 URL 全通道竞速——
//! 每条腿头一到就拉体，数据先攒着、字节进交付计数（助手测速）；
//! 主流程不计时，活着的腿都拿到助手结算的实测速度后最快的当赢家，
//! 赢家攒下的字节先交客户端再接着流，其余腿掐掉。
//! 竞速被客户端掐断不算赛完：同一文件的下一个请求照样重赛（按"赛完了没有"判首片）。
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

use crate::server::protocol::BoxBody;
use crate::util::LogFn;
use bytes::Bytes;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use download_picker as picker;
use http_body_util::BodyExt;
use range::parse_content_range;
use wire::LegFail;

/// 总长未知时 open-ended 片的估计字节（ECT 排程用，只影响派发不影响正确性）。
const SLICE_DEFAULT: u64 = 4 * 1024 * 1024;

/// 片字节：Range 区间长（open-ended 用总长截尾，总长未知按估计值）。
fn slice_len(range_start: u64, range_end: Option<u64>, total: Option<u64>) -> u64 {
    match range_end {
        Some(end) => end.saturating_sub(range_start).saturating_add(1),
        None => total
            .map(|t| t.saturating_sub(range_start))
            .filter(|n| *n > 0)
            .unwrap_or(SLICE_DEFAULT),
    }
}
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

/// 门入口：竞速还没赛完的地址 = 首片（建队竞速开场）；赛完后的片走 ECT 调度派发。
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

    // 首片看"竞速赛完了没有"，不看"是不是第一次到达"：竞速被客户端掐断
    // 不算赛完，同一文件的下一个请求照样重赛（按实测选来源），而不是带着
    // 零测速数据进后续片调度、只能按列表顺序选来源。
    registry::register(&key, None);
    if !registry::raced(&key) {
        return Some(first_slice_race(log, out, host, &path, &key, &chain_host).await);
    }
    Some(dispatch_slice(log, out, host, &path, &key, &chain_host).await)
}

/// 首片编排：同资产并发分片只建一次队；赛完（赢家交付或任何失败收场）才记
/// "赛过"。被客户端掐断（本函数半途被丢）走不到记账那行，下一个请求照旧重赛。
async fn first_slice_race(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    key: &str,
    chain_host: &str,
) -> hyper::Response<BoxBody> {
    // 同资产并发分片只建一次队：后来者等锁，醒来时前一位已赛完就转后续片调度。
    let gate = {
        let mut g = gates().lock().unwrap();
        g.entry(key.to_string()).or_default().clone()
    };
    let _g = gate.lock().await;
    if registry::raced(key) {
        return dispatch_slice(log, out, host, path, key, chain_host).await;
    }
    let resp = race_first_slice(log, out, host, path, key, chain_host).await;
    registry::mark_raced(key);
    resp
}

/// 首片竞速本体：每来源建首条通道（5s 窗到点不等）→ 整批入架全领 →
/// 第一片 URL 发每条通道，头一到就拉体攒数据记速；主流程不计时，
/// 活着的腿都拿到助手结算的实测速度后最快的当赢家，其余腿掐掉。
async fn race_first_slice(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    key: &str,
    chain_host: &str,
) -> hyper::Response<BoxBody> {
    // 建队：每来源一条，5s 窗到点不等。
    let built = legs::first_legs(key, host, chain_host, log).await;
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

    // 竞速：每条通道一个任务发第一片；头一到就拉体——数据攒进私有缓冲
    // （赢家要交客户端）、字节进交付计数（助手测速）。被掐（输家）/中奖
    // （赢家交货）随时听主流程号令。
    struct Racer {
        id: u64,
        done: Arc<AtomicBool>,
        stop: Arc<tokio::sync::Notify>,
        win: Arc<tokio::sync::Notify>,
        rx: Option<tokio::sync::oneshot::Receiver<Handover>>,
    }
    /// 赢家交货：通道 + 响应（体续流）+ 开场攒下的字节 + 甩单地址与首字耗时。
    type Handover = (
        picker::Channel,
        hyper::Response<BoxBody>,
        Vec<Bytes>,
        Option<String>,
        Duration,
    );
    /// 收场保险：主流程失败/取消时掐掉全部腿（连接不被任务攥死）；
    /// 正常交货路径输家已逐个掐过，此处再触发只是空响。
    struct KillAllOnDrop(Vec<Arc<tokio::sync::Notify>>);
    impl Drop for KillAllOnDrop {
        fn drop(&mut self) {
            for n in &self.0 {
                n.notify_one();
            }
        }
    }
    let mut racers: Vec<Racer> = Vec::new();
    for ch in chans {
        let Ok(req) = wire::request_for_url(out, key) else { continue };
        let ch_id = ch.id;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let done = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(tokio::sync::Notify::new());
        let win = Arc::new(tokio::sync::Notify::new());
        let (done2, stop2, win2) = (done.clone(), stop.clone(), win.clone());
        let key2 = key.to_string();
        let log2 = log.clone();
        tokio::spawn(async move {
            let (done, stop, win) = (done2, stop2, win2);
            let mut ch = ch;
            let counter = ch.counter.clone();
            let t0 = Instant::now();
            match wire::fetch_on_chan(&mut ch, &req, &key2, &log2).await {
                Ok((resp, resolved)) => {
                    let ttfb = t0.elapsed();
                    let (parts, body) = resp.into_parts();
                    let mut live: Option<BoxBody> = Some(body);
                    let mut pre: Vec<Bytes> = Vec::new();
                    loop {
                        tokio::select! {
                            _ = stop.notified() => {
                                // 被掐：开场攒的字节是重复数据（全场拉同一片），弃。
                                let id = ch.id;
                                live = None;
                                drop(ch);
                                picker::retire(&key2, id);
                                done.store(true, Ordering::Relaxed);
                                return;
                            }
                            _ = win.notified() => {
                                // 中奖：通道、响应、攒下的字节一并交门交付。
                                let resp = hyper::Response::from_parts(
                                    parts,
                                    live.take().unwrap_or_else(|| {
                                        BoxBody::new(
                                            http_body_util::Empty::<Bytes>::new()
                                                .map_err(std::io::Error::other),
                                        )
                                    }),
                                );
                                let _ = tx.send((ch, resp, pre, resolved, ttfb));
                                done.store(true, Ordering::Relaxed);
                                return;
                            }
                            f = async { live.as_mut().unwrap().frame().await }, if live.is_some() => match f {
                                Some(Ok(f)) => {
                                    let len = f.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                                    counter.fetch_add(len, Ordering::Relaxed);
                                    if let Some(b) = f.data_ref() {
                                        pre.push(b.clone());
                                    }
                                }
                                Some(Err(_)) => {
                                    // 流错误：死腿，除名断连。
                                    let id = ch.id;
                                    live = None;
                                    drop(ch);
                                    picker::retire(&key2, id);
                                    done.store(true, Ordering::Relaxed);
                                    return;
                                }
                                None => {
                                    let got: u64 = pre.iter().map(|b| b.len() as u64).sum();
                                    if got == 0 {
                                        // 片读满却零字节：这腿没贡献，自己除名收场。
                                        let id = ch.id;
                                        live = None;
                                        drop(ch);
                                        picker::retire(&key2, id);
                                        done.store(true, Ordering::Relaxed);
                                        return;
                                    }
                                    // 片读满：按实际时长把速度报给助手（干完按实际
                                    // 时长、1s 没到也计——行被本任务攥着，助手的
                                    // 收工扫尾看不见），然后停着等主流程发落。
                                    speedman::note_done(&key2, ch.id, ch.label(), got, t0.elapsed());
                                    live = None;
                                }
                            }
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
                    done.store(true, Ordering::Relaxed);
                }
                Err(LegFail::Dead(_)) => {
                    // 死腿：户口除名，连接随 Drop 断连。
                    picker::retire(&key2, ch.id);
                    drop(ch);
                    done.store(true, Ordering::Relaxed);
                }
            }
        });
        racers.push(Racer {
            id: ch_id,
            done,
            stop,
            win,
            rx: Some(rx),
        });
    }

    // 收场保险：主流程失败/取消时全部腿都掐掉（连接不被任务攥死）；
    // 正常交货路径输家已逐个掐过，此处再触发只是空响。
    let _kill_all = KillAllOnDrop(racers.iter().map(|r| r.stop.clone()).collect());

    // 收割赢家：不计时——向助手要每条活腿的实测速度（忙满 1s 才结算、
    // 干完的自报实际时长），活腿都拿到速度才比大小，最快的当赢家；
    // 腿死了自然出局，全死光才失败。
    let mut alive: Vec<usize> = (0..racers.len()).collect();
    let (win_i, bps) = loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        alive.retain(|&i| !racers[i].done.load(Ordering::Relaxed));
        if alive.is_empty() {
            (log)(&format!("[下载门] {host}{path} 竞速全腿死, 直接失败"));
            return super::plain_502();
        }
        let measured: Vec<(usize, u64)> = alive
            .iter()
            .filter_map(|&i| speedman::chan_speed(key, racers[i].id).map(|s| (i, s)))
            .collect();
        if measured.len() == alive.len() {
            let best = measured.into_iter().max_by_key(|&(_, s)| s).unwrap();
            if best.1 > 0 {
                break best;
            }
        }
        // 有腿还没测到速度、或全场 0 速度（全员头快体慢）：等助手下一轮。
    };
    // 中奖的交货，其余掐掉（任务自己除名收摊）。
    for (i, r) in racers.iter().enumerate() {
        if r.done.load(Ordering::Relaxed) {
            continue;
        }
        if i == win_i {
            r.win.notify_one();
        } else {
            r.stop.notify_one();
        }
    }
    let Ok((mut win_ch, resp, pre, resolved, ttfb)) = racers[win_i].rx.take().unwrap().await else {
        (log)(&format!("[下载门] {host}{path} 竞速赢家交货失败, 直接失败"));
        return super::plain_502();
    };
    (log)(&format!(
        "[下载门] {host}{path} 竞速赢家 {} 实测 {bps}B/s",
        win_ch.label()
    ));
    rack::set_ramp(key, win_ch.id, ttfb);
    if let Some(url) = resolved {
        win_ch.resolved = Some(url);
    }
    wrap_counted_pre(resp, win_ch, key, out, chain_host, log, host, path, pre)
}

/// 跳转目标的 origin（scheme://host）：记来源户口、建腿用，不挑不拣。
fn kick_origin(kick_url: &str) -> Option<String> {
    let (scheme, rest) = kick_url.split_once("://")?;
    let host = rest.split('/').next()?;
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

/// 甩单处理：甩单源出局 + 真源登记；真源缺通道时建一条交回，
/// 入架方式（待命/即开工）归调用方定；提取不了 origin/建腿失败 = None。
async fn note_kick_build(
    key: &str,
    kicked_source: &str,
    kick_url: &str,
    log: &LogFn,
) -> Option<picker::Channel> {
    (log)(&format!("[下载门] 甩单记账: {kicked_source} -> {kick_url}"));
    rack::mark_kicked(key, kicked_source);
    let origin = kick_origin(kick_url)?;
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
    let slice_bytes = slice_len(range_start, range_end, registry::total_of(key));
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
                rack::note_task(key, ch.id, slice_bytes); // 开工即记在途：等响应头那几秒也算它压着这片
                match wire::fetch_on_chan(&mut ch, out, key, log).await {
                    Ok((resp, resolved)) => {
                        if let Some(url) = resolved {
                            ch.resolved = Some(url);
                        }
                        return wrap_counted(resp, ch, key, out, chain_host, log, host, path);
                    }
                    Err(LegFail::Kick(url)) => {
                        // 甩单：旧源出局，真源建腿即开工重发同一请求（每腿只跟一次甩单）。
                        let label = ch.label().to_string();
                        picker::retire(key, ch.id);
                        drop(ch);
                        if let Some(mut new_ch) = note_kick_build(key, &label, &url, log).await {
                            rack::register_busy(key, &new_ch);
                            rack::note_task(key, new_ch.id, slice_bytes); // 开工即记在途
                            match wire::fetch_on_chan(&mut new_ch, out, key, log).await {
                                Ok((resp, resolved)) => {
                                    if let Some(url) = resolved {
                                        new_ch.resolved = Some(url);
                                    }
                                    return wrap_counted(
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
                rack::note_task(key, ch.id, slice_bytes); // 开工即记在途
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
                        return wrap_counted(resp, ch, key, out, chain_host, log, host, path);
                    }
                    Err(LegFail::Kick(url)) => {
                        // 甩单：旧源出局，真源建腿即开工重发同一请求（每腿只跟一次甩单）。
                        let label = ch.label().to_string();
                        picker::retire(key, ch.id);
                        drop(ch);
                        if let Some(mut new_ch) = note_kick_build(key, &label, &url, log).await {
                            rack::register_busy(key, &new_ch);
                            rack::note_task(key, new_ch.id, slice_bytes); // 开工即记在途
                            match wire::fetch_on_chan(&mut new_ch, out, key, log).await {
                                Ok((resp, resolved)) => {
                                    if let Some(url) = resolved {
                                        new_ch.resolved = Some(url);
                                    }
                                    return wrap_counted(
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
        rack::note_task(key, ch.id, slice_bytes); // 开工即记在途
        match wire::fetch_on_chan(&mut ch, out, key, log).await {
            Ok((resp, resolved)) => {
                if let Some(url) = resolved {
                    ch.resolved = Some(url);
                }
                return wrap_counted(resp, ch, key, out, chain_host, log, host, path);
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


/// 响应包计数体：非 200/206 或范围不可解析的原样返回不包（无开场前缀）。
#[allow(clippy::too_many_arguments)]
fn wrap_counted(
    resp: hyper::Response<BoxBody>,
    src: picker::Channel,
    key: &str,
    out: &hyper::Request<BoxBody>,
    chain_host: &str,
    log: &LogFn,
    host: &str,
    path: &str,
) -> hyper::Response<BoxBody> {
    wrap_counted_pre(resp, src, key, out, chain_host, log, host, path, Vec::new())
}

/// 同上，带竞速开场攒下的前缀字节（赢家先交这些再接续流）。
#[allow(clippy::too_many_arguments)]
fn wrap_counted_pre(
    resp: hyper::Response<BoxBody>,
    src: picker::Channel,
    key: &str,
    out: &hyper::Request<BoxBody>,
    _chain_host: &str,
    log: &LogFn,
    host: &str,
    path: &str,
    pre: Vec<Bytes>,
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
    let (parts, body) = resp.into_parts();
    // 本片体长（206/200 的 Content-Length，完结判据）。
    let expect = parts.headers.get(http::header::CONTENT_LENGTH).and_then(|v| {
        v.to_str().ok().and_then(|v| v.parse::<u64>().ok())
    });
    // 在途记账：头到了按实际体长入账（竞速赢家没经过调度声明，在此记；调度派出的
    // 片开工时已按区间长记过，这里用实际体长校准）。
    rack::note_task(
        key,
        src.id,
        expect.unwrap_or_else(|| slice_len(range_start, range_end, total)),
    );
    let counted = CountingBody {
        pre: pre.into_iter().collect(),
        inner: body,
        counter: src.counter.clone(),
        key: key.to_string(),
        ch: Some(src),
        delivered: 0,
        expect,
        range_start,
        range_end,
        total,
        label: format!("{host}{path}"),
        log: log.clone(),
    };
    hyper::Response::from_parts(parts, BoxBody::new(counted))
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
                pre: Default::default(),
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
    /// 竞速开场攒下的前缀字节（赢家先交这些再接续流；其余路径为空）。
    pre: std::collections::VecDeque<Bytes>,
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
        // 竞速开场攒下的字节先交（交付记账；速度计数任务拉体时已记过，不重记）。
        if let Some(b) = this.pre.pop_front() {
            this.delivered += b.len() as u64;
            if let Some(ch) = &this.ch {
                rack::note_delivered(&this.key, ch.id, b.len() as u64); // 在途：交多少减多少
            }
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(b))));
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                let len = f.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                this.counter.fetch_add(len, Ordering::Relaxed);
                this.delivered += len;
                if let Some(ch) = &this.ch {
                    rack::note_delivered(&this.key, ch.id, len); // 在途：交多少减多少
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(None) => {
                // 片流完：记覆盖账（盖满=下载完成，当场收尸）；再看队列有没有
                // 排队的片，有就原地续命服务（连接移交排队片）；没有才归架待命。
                this.settle();
                if let Some(ch) = this.ch.take() {
                    match rack::dequeue(&this.key, ch.id) {
                        Some(job) => {
                            let key2 = this.key.clone();
                            let log2 = this.log.clone();
                            tokio::spawn(serve_queued(key2, ch, job, log2));
                            // 不 restock：连接跟着排队片走了。
                        }
                        None => picker::restock(&this.key, ch),
                    }
                }
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let mut h = self.inner.size_hint();
        let pre: u64 = self.pre.iter().map(|b| b.len() as u64).sum();
        // 先抬 upper 再抬 lower：set_lower 断言 lower <= upper。
        if let Some(u) = h.upper() {
            h.set_upper(u.saturating_add(pre));
        }
        h.set_lower(h.lower().saturating_add(pre));
        h
    }

    fn is_end_stream(&self) -> bool {
        self.pre.is_empty() && (self.ch.is_none() || self.inner.is_end_stream())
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
