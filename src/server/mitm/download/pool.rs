//! 下载通道池（②）：通道字典（每通道一条状态账）、唯一通道供给方、<4MB 自闭环。
//! 首连接即探针：206 拉 [0,10KB) 作首段，body 不丢弃；小文件直接转 200，中等文件同通道多 stream
//! 分片，经 MergeBody 按字节序交付。≥4MB / 探测异常 / 任一段失败 → 回原链路，不进派发器、不产面板。
//! 拨号听 crew 调令（镜像清单读取只归 crew）；数据中枢（hub）由池喂帧。
use super::plan::{segments_for, ECT_THRESHOLD};
use super::{
    crew,
    direct::{self, Tpl},
    merge::{self, MergeBody, MAX_DEAD_FILLS, TICK_MS},
};
use super::super::{path_of, UpstreamInfo};
use crate::server::{
    protocol::{self, BoxBody},
    upstream,
};
use crate::util::LogFn;
use crate::pool;
use bytes::Bytes;
use futures_util::future::join_all;
use http::{HeaderMap, StatusCode};
use hyper::body::Frame;
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

/// 探针长度（与 direct 一致）：既是探大小的请求，也是交付首段前缀。
const PROBE_BYTES: u64 = 10 * 1024;
/// 段响应头预算：防上游装死。
const SEG_HEAD_BUDGET: Duration = Duration::from_secs(8);
/// 段级重试次数（同通道重拉整段，头未发出前不交半截）。
const SEG_ATTEMPTS: u8 = 3;
/// 面板缓存有效期：命中直接复用通道连接，读数仍每次实时读字典。
const PANEL_TTL: Duration = Duration::from_secs(5);
/// 按 chain_host 缓存已建面板 + 建好时刻；TTL 到期或面板空则重建。
static PANEL_CACHE: LazyLock<Mutex<HashMap<String, (ChannelPanel, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 硬错误降权窗；全体都在窗内则放开过滤。
const MIRROR_FAIL_WINDOW_MS: u64 = 45_000;
/// 超时类失败降权窗。
const TIMEOUT_FAIL_WINDOW_MS: u64 = 15_000;

/// 每条通道一条状态账（数据字典）：在途字节/流数、单流稳态速度、失败降权窗、
/// 建连首包 ttfb、爬坡 EMA，外加数据中枢 hub（平滑速度/间隔/停滞/振荡率）。
#[derive(Default)]
pub(in crate::server::mitm) struct ChannelState {
    pub(in crate::server::mitm) in_flight_bytes: std::sync::atomic::AtomicU64,
    pub(in crate::server::mitm) in_flight_streams: std::sync::atomic::AtomicU64,
    /// 单流稳态速度 B/s EMA(α=1/4)，取切片段 350-500ms 窗；ECT 分母=速度×在途流数，0=无历史垫底。
    pub(in crate::server::mitm) steady_rate_bps: std::sync::atomic::AtomicU64,
    /// 失败降权到期时刻(纪元 ms)，0=健康；超时短窗、硬错长窗。
    pub(in crate::server::mitm) fail_until: std::sync::atomic::AtomicU64,
    /// 请求→响应头毫秒 EMA(α=1/4)，镜像腿建连+首包估计；直连腿不写恒 0。
    pub(in crate::server::mitm) ttfb_ms: std::sync::atomic::AtomicU64,
    /// 爬坡毫秒 EMA(α=1/4)=响应头→首帧；切尾判据与 ECT 派发读它；镜像首切/补发、直连段写，单流不写(0=无先验)。
    pub(in crate::server::mitm) ramp_ms: std::sync::atomic::AtomicU64,
    /// 最近一次片下完耗时毫秒 [首字节,归零]，不含爬坡；面板读数。
    pub(in crate::server::mitm) done_ms: std::sync::atomic::AtomicU64,
    /// 最近一次下完是否落在 350ms 窗口内（拿不到稳态速度、用下完耗时补 ECT）；面板读数。
    pub(in crate::server::mitm) quick_done: std::sync::atomic::AtomicBool,
    /// 数据中枢：逐帧平滑速度/间隔/停滞 + 500ms 结算振荡率（全原子，听池调令）。
    pub(in crate::server::mitm) hub: super::hub::HubLedger,
}

static CHANNEL_STATE: LazyLock<Mutex<HashMap<String, Arc<ChannelState>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 通道字典取账：按 key（镜像 URL 或 direct/{host}）拿/建状态条。
pub(in crate::server::mitm) fn load_of(key: &str) -> Arc<ChannelState> {
    let mut g = CHANNEL_STATE.lock().unwrap_or_else(|p| p.into_inner());
    g.entry(key.to_string())
        .or_insert_with(|| Arc::new(ChannelState::default()))
        .clone()
}

/// 直连候选的记账键(mod.rs 组装直连腿前后共用)。
pub(in crate::server::mitm) fn direct_load_key(chain_host: &str) -> String {
    format!("direct/{chain_host}")
}

/// 硬错误降权 45s；超时类(拨号/首包/起流超时)降权 15s。
pub(in crate::server::mitm) fn mark_fail(st: &ChannelState, timeout_only: bool) {
    let win = if timeout_only {
        TIMEOUT_FAIL_WINDOW_MS
    } else {
        MIRROR_FAIL_WINDOW_MS
    };
    // 取更晚的截止：避免短窗覆盖长窗。
    st.fail_until
        .fetch_max(crate::util::now_ms().saturating_add(win), std::sync::atomic::Ordering::Relaxed);
}

pub(in crate::server::mitm) fn fail_window_active(st: &ChannelState, now: u64) -> bool {
    let until = st.fail_until.load(std::sync::atomic::Ordering::Relaxed);
    until != 0 && now < until
}

/// 镜像腿"请求→响应头"毫秒入账（EMA α=1/4，首次直入）；只镜像腿写，直连键恒 0。
pub(in crate::server::mitm) fn note_ttfb(key: &str, ms: u64) {
    let st = load_of(key);
    let old = st.ttfb_ms.load(std::sync::atomic::Ordering::Relaxed);
    let ema = if old == 0 { ms } else { old * 3 / 4 + ms / 4 };
    st.ttfb_ms.store(ema, std::sync::atomic::Ordering::Relaxed);
}

/// 爬坡毫秒入账（EMA α=1/4，响应头→首帧），ChannelGuard 首帧时调；切尾判据与 ECT 派发读它。
pub(in crate::server::mitm) fn note_ramp(st: &ChannelState, ms: u64) {
    let old = st.ramp_ms.load(std::sync::atomic::Ordering::Relaxed);
    let ema = if old == 0 { ms } else { old * 3 / 4 + ms / 4 };
    st.ramp_ms.store(ema, std::sync::atomic::Ordering::Relaxed);
}

/// 段级稳态速度入账（EMA α=1/4），MergeBody 于 500ms 窗/提前收尾时交；0(空窗)不写。
pub(in crate::server::mitm) fn note_steady(key: &str, bps: f64) {
    if !bps.is_finite() || bps <= 0.0 {
        return;
    }
    let st = load_of(key);
    let sample = bps as u64;
    let old = st.steady_rate_bps.load(std::sync::atomic::Ordering::Relaxed);
    let ema = if old == 0 { sample } else { old * 3 / 4 + sample / 4 };
    st.steady_rate_bps.store(ema, std::sync::atomic::Ordering::Relaxed);
}

/// 通道当前有流在跑（在途流数 > 0）。归零=片下完，通道转闲，可派新片。
pub(crate) fn active(st: &ChannelState) -> bool {
    st.in_flight_streams
        .load(std::sync::atomic::Ordering::Relaxed)
        > 0
}

/// 记账守卫：派发记在途、逐帧归还、Drop 清残余；归还封顶于记账额。
pub(in crate::server::mitm) struct ChannelGuard {
    st: Arc<ChannelState>,
    /// 大文件标记：false=小文件流，与速度/在途/失败窗无关。
    big: bool,
    charged: u64,
    delivered: u64,
    /// 切片段传输起点（收到 206 的时刻）：首帧据此记爬坡。
    seg_start: Option<Instant>,
    /// 首包时刻：用于区分握手慢/传输慢。
    seg_first: Option<Instant>,
}

impl ChannelGuard {
    /// big=false=小文件流：零充值/归还/采样，与大文件机器解耦。
    pub(in crate::server::mitm) fn charge(st: Arc<ChannelState>, new_bytes: u64, big: bool) -> Self {
        let charged = if big { new_bytes } else { 0 };
        if big {
            st.in_flight_bytes
                .fetch_add(charged, std::sync::atomic::Ordering::Relaxed);
            st.in_flight_streams
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        ChannelGuard {
            st,
            big,
            charged,
            delivered: 0,
            seg_start: None,
            seg_first: None,
        }
    }

    /// 切片段：记下传输起点(响应头到达)，首帧据此记爬坡。
    pub(in crate::server::mitm) fn segment_from(mut self, t: Instant) -> Self {
        self.seg_start = Some(t);
        self
    }

    /// 交付一帧：按记账额归还(封顶)；速度走 MergeBody 500ms 稳态窗 + hub 逐帧账。
    pub(in crate::server::mitm) fn on_frame(&mut self, n: u64) {
        if n > 0 {
            // 数据中枢逐帧记账：平滑速度/间隔/停滞（听池调令，喂帧入口收敛在这里）。
            self.st.hub.record_frame(n);
        }
        if n > 0 && self.seg_first.is_none() {
            let at = Instant::now();
            self.seg_first = Some(at);
            // 首帧记爬坡：仅 seg_start 有值时(切片段/补发/直连段)。
            if let Some(start) = self.seg_start {
                note_ramp(&self.st, at.saturating_duration_since(start).as_millis() as u64);
            }
        }
        let credit = n.min(self.charged.saturating_sub(self.delivered));
        self.delivered += credit;
        if credit > 0 {
            self.st
                .in_flight_bytes
                .fetch_sub(credit, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl Drop for ChannelGuard {
    fn drop(&mut self) {
        if !self.big {
            return; // 小文件流零充值/归还。
        }
        let residual = self.charged.saturating_sub(self.delivered);
        if residual > 0 {
            self.st
                .in_flight_bytes
                .fetch_sub(residual, std::sync::atomic::Ordering::Relaxed);
        }
        // 流数随流终结归位；稳态速度沿用旧值，不随流闲重置。
        self.st
            .in_flight_streams
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// 面板里的通道：镜像和直连都带 h2 句柄；key 是通道字典记账键（ECT 读它）。
#[derive(Clone)]
pub(super) enum ChannelKind {
    Mirror { base: String, up: upstream::H2Upstream },
    Direct(upstream::H2Upstream),
}

#[derive(Clone)]
pub(super) struct Channel {
    pub(super) key: String,
    pub(super) kind: ChannelKind,
}

/// 就绪面板：建齐后交给派发器；派发器不建通道，只从这里要。
#[derive(Clone)]
pub(super) struct ChannelPanel {
    pub(super) channels: Vec<Channel>,
}

/// 建齐面板（镜像按 crew 拨号 + 直连池）：唯一通道供给口。
/// 命中 TTL 内缓存直接复用通道连接；读数不缓存，仍由派发器实时读字典。
/// 镜像建连失败跳过，不交半就绪面板。
pub(super) async fn ensure_channels(host: &str, chain_host: &str, log: &LogFn) -> ChannelPanel {
    if let Some((panel, at)) = PANEL_CACHE.lock().unwrap().get(chain_host) {
        if at.elapsed() < PANEL_TTL && !panel.channels.is_empty() {
            return panel.clone();
        }
    }
    let mut channels = Vec::new();
    // 拨号听 crew 调令：镜像清单读取只归 crew，每家只拨一次，失败不重拨。
    for (mirror, result) in crew::dial_crew(chain_host, log).await {
        match result {
            Ok(up) => channels.push(Channel {
                key: mirror.clone(),
                kind: ChannelKind::Mirror { base: mirror, up },
            }),
            Err(e) => (log)(&format!("[下载池] 镜像 {mirror} 建连跳过({e})")),
        }
    }
    // 直连只要一条：h2 多流复用，不按 host 分档、不多 IP 补建。
    let key = direct_load_key(chain_host);
    for up in pool::gather_channels(host, 1, log).await {
        channels.push(Channel {
            key: key.clone(),
            kind: ChannelKind::Direct(up),
        });
    }
    let panel = ChannelPanel { channels };
    if !panel.channels.is_empty() {
        PANEL_CACHE
            .lock()
            .unwrap()
            .insert(chain_host.to_string(), (panel.clone(), Instant::now()));
    }
    panel
}

/// 探大小结果：总长 + 是否够格进切片。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// 拿到总长，交分档决策。
    Total(u64),
    /// 上游不回长度（chunked/无 Content-Range）→ 交回单流。
    Unknown,
}

/// 从探片响应头解析总长：优先 Content-Range 的 `/total`，退回 Content-Length。
pub(crate) fn parse_total(content_range: Option<&str>, content_length: Option<&str>) -> Probe {
    if let Some(total) = merge::content_range_total(content_range) {
        return Probe::Total(total);
    }
    match content_length.and_then(|v| v.parse::<u64>().ok()) {
        Some(n) if n > 0 => Probe::Total(n),
        _ => Probe::Unknown,
    }
}

/// <4MB 的切片决策：按分档把 [0,total) 切成零缝区间；≥4MB 交派发器（返回空表示不在本池闭环）。
pub(crate) fn plan_small(total: u64) -> Vec<(u64, u64)> {
    if total >= ECT_THRESHOLD {
        return Vec::new(); // ≥4MB：交派发器
    }
    let n = segments_for(total);
    if n <= 1 {
        return Vec::new(); // ≤128K 单流，不分片
    }
    merge::split_even(0, total, n)
}

/// 切片是否落在池内闭环（<4MB 且非单流）。派发器与单流都不在这里。
pub(crate) fn is_pool_closed(total: u64) -> bool {
    total < ECT_THRESHOLD && segments_for(total) > 1
}

/// 单字节探片（bytes=a-a）：外部下载器探总长。找直连通道池要一条通道，
/// 原请求原样发、原样回；不探区间大小、不切片、不建面板、不进派发器。
/// 拿通道失败或起流失败 → None 交回原链路，不把半截响应交出去。
pub(super) async fn probe_direct(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
) -> Option<hyper::Response<BoxBody>> {
    let path = path_of(out.uri());
    let up = crate::pool::gather_channels(host, 1, log)
        .await
        .into_iter()
        .next()?;
    match upstream::stream_on(&up, out, &None::<Bytes>, SEG_HEAD_BUDGET).await {
        Ok((resp, _ms)) => Some(resp),
        Err(e) => {
            (log)(&format!(
                "[下载池] {host}{path} 单字节探片直发失败({e}), 回原链路"
            ));
            None
        }
    }
}

/// 池真实入口：池内闭环拉 <4MB 文件；返回 None 交回原链路。
///
/// 流程：借池子取一条直连 h2 → `[0,10KB)` 探针 → 总长判定 → 小文件直接交付 /
/// 中等文件剩余段同通道并发 → MergeBody 按字节序交付。所有失败都在头发出前回退。
pub(super) async fn acquire_small(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    info: &UpstreamInfo,
) -> Result<Option<hyper::Response<BoxBody>>, String> {
    let path = path_of(out.uri());
    let Some(up) = crate::pool::gather_channels(host, 1, log).await.into_iter().next() else {
        return Ok(None); // 池冷且建连失败：交原链路兜底
    };
    *info.lock().unwrap() = up.ip.clone();

    let tpl = Tpl::of(out);
    let probe_req = tpl.build(0, PROBE_BYTES)?;
    let probe = tokio::time::timeout(
        SEG_HEAD_BUDGET,
        upstream::h2_send(&up, &probe_req, &None::<Bytes>),
    )
    .await
    .map_err(|_| "探片响应头超时".to_string())??;
    if probe.status() != StatusCode::PARTIAL_CONTENT {
        drop(probe.into_body()); // 上游忽略 Range：不记死，交原链路
        return Ok(None);
    }

    let cr = probe
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok());
    let total = match parse_total(
        cr,
        probe
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
    ) {
        Probe::Total(t) if t > 0 => t,
        _ => {
            drop(probe.into_body());
            return Ok(None);
        }
    };
    // ≥4MB 属派发器；10KB~128K 按档是单流，不在池内切片。两者都回原链路，
    // 这里不建镜像通道、不切 32 片、不碰面板。
    if total > PROBE_BYTES && !is_pool_closed(total) {
        drop(probe.into_body());
        return Ok(None);
    }

    // 探针区间必须精确覆盖开头：起点 0；小文件短探针覆盖到 total-1，常规探针到 10KB-1。
    let want_end = total.min(PROBE_BYTES) - 1;
    if merge::content_range_start(cr) != Some(0) || merge::content_range_end(cr) != Some(want_end)
    {
        drop(probe.into_body());
        return Ok(None);
    }

    let probe_hs = probe.headers().clone();
    let prefix = tokio::time::timeout(SEG_HEAD_BUDGET, http_body_util::BodyExt::collect(probe.into_body()))
        .await
        .map_err(|_| "探片体收集超时".to_string())?
        .map_err(|e| format!("探片体读取失败: {e}"))?
        .to_bytes();
    if prefix.len() as u64 != want_end + 1 {
        (log)(&format!(
            "[下载池] {host}{path} 探针体不足({}B/{}B), 回原链路",
            prefix.len(),
            want_end + 1
        ));
        return Ok(None);
    }

    // 小文件：探针一次拿全，body 不丢弃，直接转 200 交付（不多一次往返）。
    if total <= PROBE_BYTES {
        (log)(&format!(
            "[下载池] {host}{path} {total}B 探针即全量, 池内单流交付"
        ));
        return Ok(into_200(&probe_hs, total, protocol::full_body(prefix)));
    }

    // 中等文件：首段是探针的 [0,10KB)，剩余按分档切成 n-1 段，同通道并发拉。
    let n = plan_small(total).len().max(2);
    let segs = merge::split_even(PROBE_BYTES, total - PROBE_BYTES, n - 1);
    let futs = segs.iter().map(|&(s, e)| {
        let up = up.clone();
        let tpl = tpl.clone();
        let log = log.clone();
        async move {
            let mut last = String::new();
            for _ in 0..SEG_ATTEMPTS {
                let res = tokio::time::timeout(
                    SEG_HEAD_BUDGET,
                    direct::fetch_segment(&up, &tpl, s, e, &log),
                )
                .await;
                match res {
                    Ok(Ok(v)) => return Ok(v),
                    Ok(Err(err)) => last = err,
                    Err(_) => last = "段响应头超时".to_string(),
                }
            }
            Err(last)
        }
    });
    let results = join_all(futs).await;
    if let Some((i, why)) = results
        .iter()
        .enumerate()
        .find_map(|(i, r)| r.as_ref().err().map(|e| (i, e)))
    {
        (log)(&format!(
            "[下载池] {host}{path} 第 {} 段失败({why}), 回原链路",
            i + 1
        ));
        return Ok(None); // 头未发出，重头走旧链路安全
    }

    let owner = format!("pool/{host}");
    let mut entries: Vec<(u64, u64, std::time::Instant, BoxBody, String)> =
        Vec::with_capacity(segs.len() + 1);
    entries.push((
        0,
        PROBE_BYTES,
        std::time::Instant::now(),
        protocol::full_body(prefix),
        owner.clone(),
    ));
    for (i, r) in results.into_iter().enumerate() {
        let Ok((body, _hs)) = r else {
            return Ok(None);
        };
        entries.push((
            segs[i].0,
            segs[i].1,
            std::time::Instant::now(),
            body,
            owner.clone(),
        ));
    }

    // 缺口补发仍骑直连：补发器由驱动循环按需叫起，不建面板、不经派发器。
    let fetch: Fetch = {
        let tpl = Arc::new(tpl);
        let host = host.to_string();
        let log = log.clone();
        Arc::new(move |from: u64, to: u64| {
            let tpl = tpl.clone();
            let host = host.clone();
            let log = log.clone();
            Box::pin(async move {
                let (up, _) = crate::pool::get_or_build(&host, &log).await?;
                let (body, _) = direct::fetch_segment(&up, &tpl, from, to, &log).await?;
                Ok(FilledSeg {
                    body,
                    owner: format!("pool/{host}"),
                })
            })
        })
    };
    let body = drive_split(
        MergeBody::new(entries, total).with_log(log.clone()),
        SplitCtx {
            fetch,
            host: host.to_string(),
            log: log.clone(),
        },
    );
    (log)(&format!(
        "[下载池] {host}{path} {total}B 切 {} 片, 池内直连并发交付",
        segs.len() + 1
    ));
    Ok(into_200(&probe_hs, total, body))
}

/// 探针 206 头 → 交付 200 头：剥 Range/逐跳头，按总长重写 Content-Length。
fn into_200(
    headers: &HeaderMap,
    total: u64,
    body: BoxBody,
) -> Option<hyper::Response<BoxBody>> {
    let builder = direct::copy_response_headers(
        hyper::Response::builder().status(StatusCode::OK),
        headers,
    );
    builder
        .header(http::header::CONTENT_LENGTH, total)
        .header(http::header::ACCEPT_RANGES, "bytes")
        .body(body)
        .ok()
}

// ---- 补发驱动：缺口/重分配尾巴从这里要新流，旁路起流不挡泵 ----

/// 起流结果：[from,to) 流 + 来源。
pub(super) struct FilledSeg {
    pub(super) body: BoxBody,
    pub(super) owner: String,
}

/// 起流函数签名类型：FetchFuture / Fetch。
pub(super) type FetchFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<FilledSeg, String>> + Send + Sync>>;
pub(super) type Fetch = Arc<dyn Fn(u64, u64) -> FetchFuture + Send + Sync>;

/// 补发调度上下文：缺口从这里要新流。
pub(super) struct SplitCtx {
    pub(super) fetch: Fetch,
    pub(super) host: String,
    pub(super) log: LogFn,
}

/// 补发响应头预算 5s。
const FILL_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// 旁路起流的结果：成功就接上这条流，失败就排队重发。
enum Filled {
    Ok {
        from: u64,
        to: u64,
        body: BoxBody,
        owner: String,
    },
    /// ms = 起流自身耗时（不含排队）。
    Err {
        from: u64,
        to: u64,
        err: String,
        ms: u128,
    },
}

/// 驱动循环被谁叫醒。
enum Wake {
    Filled(Filled),
    Frame(Option<Result<Frame<Bytes>, std::io::Error>>),
    Tick,
}

fn apply_filled(mb: &mut MergeBody, ctx: &SplitCtx, msg: Filled) {
    match msg {
        Filled::Ok {
            from,
            to,
            body,
            owner,
        } => {
            (ctx.log)(&format!(
                "[切片] {} [{from}..{to}) 起新流 ({}KB)",
                ctx.host,
                (to - from) / 1024
            ));
            mb.feed(from, to, Instant::now(), body, owner);
        }
        Filled::Err { from, to, err, ms } => {
            (ctx.log)(&format!(
                "[切片] {} [{from}..{to}) 起流失败({err}, {ms}ms)",
                ctx.host
            ));
            mb.retry_fill(from, to);
        }
    }
}

/// 补发驱动：发缺口/收停滞，其余泵数据；起流走旁路任务不挡泵。
pub(super) fn drive_split(mb: MergeBody, ctx: SplitCtx) -> BoxBody {
    let (tx, rx) = tokio::sync::mpsc::channel::<Filled>(8);
    // tx 每实例克隆一份：unfold 闭包是 FnMut，不能移出 tx。
    let stream = futures_util::stream::unfold(
        (mb, ctx, rx, Instant::now(), false),
        move |(mut mb, ctx, mut rx, t0, mut first)| {
            let tx = tx.clone();
            async move {
                loop {
                    if mb.exhausted() {
                        (ctx.log)(&format!(
                            "[切片] {} 连续 {} 次补发一个字节都没下到, 放弃",
                            ctx.host,
                            MAX_DEAD_FILLS
                        ));
                        return Some((
                            Err(std::io::Error::other("补发连续失败")),
                            (mb, ctx, rx, t0, first),
                        ));
                    }
                    // 先收旁路回来的流。
                    while let Ok(msg) = rx.try_recv() {
                        apply_filled(&mut mb, &ctx, msg);
                    }
                    // 有缺口立刻派出，不等。
                    while let Some((from, to)) = mb.take_fill() {
                        let fetch = ctx.fetch.clone();
                        let tx = tx.clone();
                        (ctx.log)(&format!(
                            "[切片] {} 派发补发 [{from}..{to}) ({}KB)",
                            ctx.host,
                            (to - from) / 1024
                        ));
                        tokio::spawn(async move {
                            let t = Instant::now();
                            let msg =
                                match tokio::time::timeout(FILL_HEAD_TIMEOUT, fetch(from, to))
                                    .await
                                {
                                    Ok(Ok(FilledSeg { body, owner })) => Filled::Ok {
                                        from,
                                        to,
                                        body,
                                        owner,
                                    },
                                    Ok(Err(e)) => Filled::Err {
                                        from,
                                        to,
                                        err: e,
                                        ms: t.elapsed().as_millis(),
                                    },
                                    Err(_) => Filled::Err {
                                        from,
                                        to,
                                        err: "起流超时".to_string(),
                                        ms: t.elapsed().as_millis(),
                                    },
                                };
                                let _ = tx.send(msg).await;
                            });
                    }
                    // 段级稳态速度落定(500ms 窗/提前收尾) → 喂通道字典。
                    for (owner, rate) in mb.take_steady_events() {
                        super::pool::note_steady(&owner, rate);
                    }
                    // 体检：停滞收尸；速度落定立即体检一次。
                    let done_event = mb.take_done_probe();
                    if done_event || mb.tick_due(Instant::now()) {
                        let now = Instant::now();
                        if mb.reap_stalled(now) {
                            (ctx.log)(&format!("[切片] {} 有段停滞, 尾巴转补发", ctx.host));
                            continue;
                        }
                    }
                    // 盯数据，顺带定时醒来收旁路结果、做体检。
                    let wake = tokio::select! {
                        Some(msg) = rx.recv() => Wake::Filled(msg),
                        r = tokio::time::timeout(Duration::from_millis(TICK_MS), std::future::poll_fn(|cx| {
                            hyper::body::Body::poll_frame(std::pin::Pin::new(&mut mb), cx)
                        })) => match r {
                            Ok(polled) => Wake::Frame(polled),
                            Err(_) => Wake::Tick,
                        },
                    };
                    match wake {
                        Wake::Filled(msg) => {
                            apply_filled(&mut mb, &ctx, msg);
                        }
                        Wake::Frame(Some(Ok(f))) => {
                            if !first && mb.sent() > 0 {
                                first = true;
                                (ctx.log)(&format!(
                                    "[切片] {} 首字节 {}ms (已交付 {}/{})",
                                    ctx.host,
                                    t0.elapsed().as_millis(),
                                    mb.sent(),
                                    mb.total()
                                ));
                            }
                            return Some((Ok(f), (mb, ctx, rx, t0, first)));
                        }
                        Wake::Frame(Some(Err(e))) => {
                            return Some((Err(e), (mb, ctx, rx, t0, first)))
                        }
                        Wake::Frame(None) => {
                            if mb.sent() >= mb.total() {
                                (ctx.log)(&format!(
                                    "[切片] {} 交付完成 {}ms",
                                    ctx.host,
                                    t0.elapsed().as_millis()
                                ));
                                return None;
                            }
                        }
                        Wake::Tick => {}
                    }
                }
            }
        },
    );
    BoxBody::new(http_body_util::StreamBody::new(stream))
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/pool.rs"]
mod tests;
