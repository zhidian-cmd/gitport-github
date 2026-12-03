//! download：下载四类唯一接口——向 h1.1 优选机器人领货直通。
//!
//! 进门先向 download_picker（h1.1 下载通道优选机器人）领通道：存货秒领；
//! 没有存货就让它建连+优选（每家启用镜像 1 条 h1.1 + 直连 1 条，2.5s 收割
//! 窗，零字节 Range 0-0 量爬坡，爬坡升序排名）。领到的通道发真实请求直通。
//! 领货失败换下一条；全灭（收割/补拨一个通道都没有）直接 502 快速失败——
//! 总机直连与门内直连腿是同一条路，全灭后再试一遍纯属重复，零镜像配置除外
//! （那不是失败兜底，是 download 门压根不接手）。
//!
//! 门内调度（看门狗兼任）：每个响应体逐帧记账——
//!   · 不切分：一条通道从头拉到尾（切尾的并行段是新连接，TCP 拥塞窗口从零
//!     爬坡，每切一刀都把爬热的连接废掉重来，正是"前面快后面慢"的制造者）。
//!     通道自然拉完健康归栈待命，后续 IDM 新分片来领货秒领复用——带宽聚合
//!     靠客户端分片数，不靠门内切；
//!   · 冻结救援：完全无数据 3s（或源流报错）→ 向机器人加单要新通道（存货
//!     秒领，存货空快拨）→ 从已交付字节发续传 Range 拼接上位，客户端响应
//!     从头到尾不断。救援连续失败 3 次放弃，回退客户端断点续传。

pub(crate) mod download_picker;
pub(crate) mod merge;
pub(crate) mod rack;

pub(crate) use download_picker::discover_template;
#[cfg(test)]
#[path = "../../../tests/server/mitm/download.rs"]
mod tests;

use crate::server::protocol::{self, BoxBody};
use crate::util::LogFn;
use bytes::Bytes;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use super::quiet;
use download_picker as picker;

/// 救援静默阈值：完全无数据 3s 才判冻结。独立固定值，与首字节爬坡无关——
/// 爬坡是"请求发出→首字节"的时延，拿去当稳态帧间隔线会把慢速传输误判成
/// 阻塞（实测 545ms 爬坡对 550ms 帧间隔曾引发全量误判风暴）。
const RESCUE_QUIET: Duration = Duration::from_secs(3);
/// 救援尝试上限：连续失败 N 次放弃该流救援，回退客户端断点续传，杜绝拨号风暴。
const RESCUE_MAX_ATTEMPTS: u32 = 3;
/// 救援续传请求预算：含响应头（通道来自存货秒领或快拨，拨号另计）。
const RESCUE_HEAD_BUDGET: Duration = Duration::from_secs(6);

// ── 入口三分判定（阶段二先建判定层，三路暂都走直通；阶段三接派活循环）──
/// 初片大小：浏览器无 Range 进门时用它探总大小，兼 1 号片。
/// 阶段二先定值，阶段三派活循环接下载流时启用（初片 256KB 兼 1 号片）。
#[allow(dead_code)]
const PROBE_SEGMENT: u64 = 256 * 1024;
/// 小文件门槛：总大小 ≤512KB 整条直通，不进派活。
const STRAIGHT_THRESHOLD: u64 = 512 * 1024;

/// Range 进门分三路：开放（0-/X- 探测或整拉）、有界（A-B 真实片）、
/// 无 Range（浏览器整拉）；多段/畸形不认。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Open,    // 开放区间：固定直连直通
    Bounded, // 有界区间：IDM 真实片
    Whole,   // 无 Range：浏览器整拉
}
fn classify_entry(range: Option<&str>) -> EntryKind {
    let Some(v) = range else { return EntryKind::Whole };
    match parse_range(v) {
        // 有起点有终点 = 有界真实片；有起点无终点 = 开放（探测/整拉）。
        Some((_, Some(_))) => EntryKind::Bounded,
        Some((_, None)) => EntryKind::Open,
        // 多段/畸形/后缀都不认——按整拉处理，交给下游原样转发。
        None => EntryKind::Whole,
    }
}

/// 分流判定：总大小未探明（None）走直通探大小；≤512KB 整条直通；
/// >512KB 标记派活（阶段二暂仍直通，阶段三接线）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Straight, // 整条直通
    Dispatch, // 交派活循环（阶段二暂直通）
}
fn route_for(total: Option<u64>) -> Route {
    match total {
        Some(t) if t > STRAIGHT_THRESHOLD => Route::Dispatch,
        _ => Route::Straight,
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

/// host 是否下载域（host 级判定；github.com 的 /releases/download 路径判定
/// 另见 is_download_class）。总机 host_class 回退分类同用此函数。
pub(crate) fn is_download_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    DOWNLOAD_HOSTS.contains(&h.as_str())
}

/// 四类进门判定（路径判定 + 硬编码下载域清单）。
///
/// - release：github.com `/releases/download` 路径（路径判定代码表达）
///   + 下载域直击（302 落点被客户端直发）
/// - codeload：源码包（硬编码下载域）
/// - 视频 / 图片：媒体 CDN（content-type 真伪由响应校验兜住：HTML/≥300 换下家）
pub(crate) fn is_download_class(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if picker::is_release_asset_path(&h, path) {
        return true;
    }
    is_download_host(&h)
}

/// 进门资格：四类 + GET。
pub(crate) fn admissible(method: &http::Method, host: &str, path: &str) -> bool {
    method == http::Method::GET && is_download_class(host, path)
}

/// 门入口：四类 GET 向优选机器人领货直通。存货秒领；没有就建连+优选。
/// 全灭直接 502（总机直连与门内直连腿同路，交回总机纯属重复）；零镜像配置
/// 才不接手交总机。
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
    let chain_host = picker::mirror_chain_host(host, &path);
    let chain = picker::mirror_chain(&chain_host);
    if chain.is_empty() {
        return None; // 零镜像配置：download 门不接手，总机直连是唯一正路
    }
    // 通道名：剥 Range 的初始 URL。
    let key = format!("https://{host}{path}");

    // 入口三分判定（阶段二）：开放区间固定直连、无 Range 浏览器整拉、
    // 有界区间 IDM 真实片。三路当前都走直通（行为不变），判定先就位、
    // 打点留痕；阶段三把 Bounded/Whole 的大片 route_for=Dispatch 接到派活循环。
    let kind = classify_entry(out.headers().get("range").and_then(|v| v.to_str().ok()));
    if quiet::first_time("dl-kind", &key) {
        // 总大小此刻未探（None）→ route_for 判 Straight；真实分流在拿到响应头后
        // 由 wrap_rescuable 的 total 承接，阶段三接派活循环时再从那里取。
        let route = route_for(None);
        (log)(&format!(
            "[下载门] {host}{path} 入口判定 {kind:?} 路由 {route:?}（阶段二暂全直通）"
        ));
    }

    // 同资产并发分片共享一次建连+优选。
    let gate = {
        let mut g = gates().lock().unwrap();
        g.entry(key.clone()).or_default().clone()
    };
    let _g = gate.lock().await;

    // 领货循环：存货秒领 → 发真实请求直通；失效换下一条；存货空且没 rally
    // 过就建连+优选一次；之后存货空则加单补拨（镜像轮转+直连混编）。
    // 全灭直接 502，不再交总机（同路重复）。
    let mut rallied = false;
    loop {
        let mut ch = match picker::take(&key, 1).into_iter().next() {
            Some(c) => c,
            None if !rallied => {
                rallied = true;
                let t0 = Instant::now();
                let ranked = picker::rally(host, &chain_host, out, &key, log).await;
                if ranked.is_empty() {
                    (log)(&format!(
                        "[下载门] {host}{path} 建连+优选全灭(2.5s 窗), 直接失败"
                    ));
                    return Some(super::plain_502());
                }
                let names: Vec<&str> = ranked.iter().map(|c| c.label()).collect();
                (log)(&format!(
                    "[下载门] {host}{path} 通道收割 {} 条({}, {}ms)",
                    ranked.len(),
                    names.join("/"),
                    t0.elapsed().as_millis()
                ));
                // 爬坡序整批入存货：最快的排最前，下一个领货即得；其余待机
                // （切尾/后续分片/救援随领，绝不闲置拨号）。
                picker::stock_put(&key, ranked);
                continue;
            }
            None => {
                // 存货空（rally 过）：向机器人加单补拨一条。
                let mut got = picker::topup(&key, host, &chain_host, 1, log).await;
                match got.pop() {
                    Some(c) => {
                        (log)(&format!(
                            "[下载门] {host}{path} 存货空, 加单补拨 {} 到货",
                            c.label()
                        ));
                        c
                    }
                    None => {
                        (log)(&format!(
                            "[下载门] {host}{path} 加单补拨全灭(1.5s 窗), 直接失败"
                        ));
                        return Some(super::plain_502());
                    }
                }
            }
        };
        match picker::fetch_on_chan(&mut ch, out, &key, log).await {
            Ok((resp, resolved)) => {
                // 直连腿跟跳落定：回写跳终点 URL，后续请求直打终点。
                if let Some(url) = resolved {
                    if quiet::first_time("dl-resolved", &key) {
                        (log)(&format!(
                            "[下载门] {host}{path} 直连通道落定跳终点 {}",
                            url_host(&url).unwrap_or_default()
                        ));
                    }
                    ch.resolved = Some(url);
                }
                let serve = wrap_rescuable(resp, ch, &key, out, &chain_host, log, host, &path);
                return Some(serve);
            }
            Err(e) => {
                if quiet::first_time("dl-lost", &key) {
                    (log)(&format!(
                        "[下载门] {host}{path} 通道 {} 失效({e}), 换下一条",
                        ch.label()
                    ));
                }
                picker::retire(&key);
            }
        }
    }
}

/// URL 的 host（小写）；解析不了给空串（仅日志用）。
fn url_host(url: &str) -> Option<String> {
    let start = url.find("://")? + 3;
    let end = start + url[start..].find('/')?;
    Some(url[start..end].to_lowercase())
}

// ───────────────────────── 门内调度：冻结救援 ─────────────────────────

/// 冻结救援共享的只读参数（看门狗与后台任务共用）。
struct RescueCtx {
    /// 资产通道名（剥 Range 的初始 URL），同时是续传请求的直连起点 URL。
    key: String,
    /// 原请求方法（恒 GET）与头快照，续传请求按原样重放（Range 另行覆盖）。
    method: http::Method,
    headers: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
    /// 原请求 Range 起点；无 Range = 0。
    range_start: u64,
    /// 原请求 Range 终点（含）；无 Range = None。
    range_end: Option<u64>,
    /// 整对象总长（Content-Range 尾段 / Content-Length），对齐校验用。
    total: Option<u64>,
    /// 镜像链键（救援快拨发车用）。
    chain_host: String,
    /// 日志前缀 {host}{path}。
    label: String,
    log: LogFn,
}

/// 下载门响应包看门狗：非 200/206 或范围不可解析的原样返回不包。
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
    let wd = Watchdog::new(body, src, ctx);
    hyper::Response::from_parts(parts, BoxBody::new(wd))
}

/// 无 Range 的裸响应同样包看门狗（续传按 bytes=N- 开区间）。
#[allow(clippy::too_many_arguments)]
fn wrap_plain(
    resp: hyper::Response<BoxBody>,
    src: picker::Channel,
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
    let wd = Watchdog::new(body, src, ctx);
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

/// 当前供数源。
enum Source {
    /// 直读体：初始原通道、救援替换后的续传体都是它（1:1 读写，客户端位置
    /// = 源位置）。ch = None 表示已被杀（过渡态）。
    Live {
        body: BoxBody,
        ch: Option<picker::Channel>,
    },
}

/// 供数一步的结局：返回 Pending / 完结 / 杀源重救。
enum Act {
    Wait,
    /// 源死亡，需要杀源并触发救援（救援不可用时由救援路径截断）。
    Rescue,
    /// 自然完结（源健康读尽）。
    Finish,
}

/// 看门狗响应体：逐帧记账——
///   · 冻结救援：完全无数据 3s（或源流报错）→ 加单要新通道 → 从已交付
///     字节续传拼接上位。原源中途复活则救援作废（仅损失一次拨号）。
///     救援连续失败 3 次 → 响应截断（客户端断点续传兜底）。
struct Watchdog {
    source: Source,
    /// 源已死标记（体报错/被杀）：等救援结果，救援没了才截断。
    dead: bool,
    rescue: Option<tokio::sync::oneshot::Receiver<Result<(picker::Channel, BoxBody), String>>>,
    /// 触发救援时的 delivered 快照：结果到达时对比判"原源已复活"。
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

    /// 杀掉当前源：通道销毁（Drop 断连）+ 计数回收；源标记为死。
    fn kill_current(&mut self) {
        let Source::Live { body, ch } = std::mem::replace(
            &mut self.source,
            Source::Live { body: protocol::empty_body(), ch: None },
        );
        drop(body);
        if ch.is_some() {
            picker::retire(&self.ctx.key);
        }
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
            let r = rescue_run(&ctx, delivered).await;
            if tx.send(r).is_err() {
                // 看门狗已没了：通道计数回收，连接随 Drop 断连。
                picker::retire(&ctx.key);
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
                            picker::retire(&this.ctx.key);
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
                        return Poll::Ready(Some(Ok(f)));
                    }
                    Poll::Ready(Some(Err(_))) => {
                        // 源流报错：杀源立即救援（流都断了，不等 3s 静默）。
                        Act::Rescue
                    }
                    Poll::Ready(None) => {
                        // 自然完结：连接健康归栈待命（后续分片/救援秒领复用）。
                        if let Some(c) = ch.take() {
                            picker::restock(&this.ctx.key, c);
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

/// 救援执行：机器人加单（存货秒领，存货空快拨）→ 按已交付字节发续传
/// Range → 校验对齐 → 交回 (新通道, 响应体)。
async fn rescue_run(
    ctx: &RescueCtx,
    delivered: u64,
) -> Result<(picker::Channel, BoxBody), String> {
    let mut rc = match picker::try_spare(&ctx.key) {
        Some(ch) => ch,
        None => picker::fast_leg(&ctx.chain_host, &ctx.chain_host, &ctx.log).await?,
    };
    let range_val = continuation_range(ctx.range_start, delivered, ctx.range_end)?;
    let mut b = hyper::Request::builder().method(ctx.method.clone());
    for (k, v) in &ctx.headers {
        b = b.header(k, v);
    }
    let mut req = b.body(protocol::empty_body()).map_err(|e| e.to_string())?;
    req.headers_mut().remove("range");
    let hv = http::HeaderValue::from_str(&range_val).map_err(|e| e.to_string())?;
    req.headers_mut().insert("range", hv);
    let fut = picker::fetch_on_chan(&mut rc, &req, &ctx.key, &ctx.log);
    let (resp, resolved) = tokio::time::timeout(RESCUE_HEAD_BUDGET, fut)
        .await
        .map_err(|_| "救援续传请求超时".to_string())??;
    if let Some(url) = resolved {
        rc.resolved = Some(url);
    }
    if let Some(e) = content_range_mismatch(resp.headers(), ctx.range_start + delivered, ctx.range_end, ctx.total) {
        return Err(e);
    }
    let (_, body) = resp.into_parts();
    Ok((rc, body))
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
