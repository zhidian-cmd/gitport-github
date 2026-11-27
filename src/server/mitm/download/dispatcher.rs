//! 派发器（阶段②）：面板就绪后做 n/m 调度 + 二次切片，逐片按 ECT 挑通道起 206 流，
//! 内部代理来源进 MergeBody 按字节序交付；外部下载器来源单流直回（下载器自己按 Range 拼）。
//! 不探大小、不建通道：面板由 pool/builder 前置建齐后才进这里。
use super::{
    direct_split::{self, Tpl},
    merge::{self, MergeBody},
    mirror::{self, LoadGuard},
};
use super::super::path_of;
use super::{builder, cutter, detector, timer, Source};
use crate::server::{
    protocol::{self, BoxBody},
    upstream,
};
use crate::{pool, util::LogFn};
use bytes::Bytes;
use futures_util::stream::unfold;
use http::{HeaderMap, HeaderValue, StatusCode};
use std::{
    collections::{HashMap, VecDeque},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

/// 大文件初片数（无 Range >4MB / 内部代理区间）。
const LARGE_SEGS: usize = 32;
/// 单家镜像最多建几条通道。
const MIRROR_CAP: usize = 5;
/// 起流头预算与驱动刷新间隔。
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(100);
const RETRY_BACKOFF: Duration = Duration::from_millis(250);
/// 同一段两次动刀的最小间隔，避免每拍重复切同一条慢腿。
const CUT_COOLDOWN: Duration = Duration::from_secs(1);
/// 通道冷却：限流类错误短暂停，404 这类明确不可用停久一点。
const CD_LIMIT: Duration = Duration::from_secs(5);
const CD_NOT_FOUND: Duration = Duration::from_secs(30);
const CD_FAIL: Duration = Duration::from_millis(500);
/// 同一段连续失败后的重派延迟：300ms 起，翻倍，封顶 5s。
const RETRY_BASE: Duration = Duration::from_millis(300);
const RETRY_MAX: Duration = Duration::from_secs(5);

/// 面板里的通道：镜像和直连都带 h2 句柄；key 是 MirrorLoad 记账键（ECT 读它）。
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

pub(super) struct ChannelPanel {
    pub(super) channels: Vec<Channel>,
}

/// n/m 调度：n=静止通道数，m=手中未派片数。
/// - m>n：取字节最大的前 n 片整片派出测速，其余继续握持。
/// - m==n：一一对应派出。
/// - m<n：算 avg，从最大片开始按 avg 二次切，剩余不足 avg 就整片保留，换下一片，直到喂满 n 条。
pub(crate) fn schedule(mut held: Vec<(u64, u64)>, n: usize) -> Vec<(u64, u64)> {
    if n == 0 || held.is_empty() {
        return Vec::new();
    }
    held.sort_by_key(|&(s, e)| std::cmp::Reverse(e - s));
    if held.len() >= n {
        held.truncate(n);
        return held;
    }
    let total: u64 = held.iter().map(|&(s, e)| e - s).sum();
    let avg = total / held.len() as u64;
    let mut out = Vec::with_capacity(n);
    for (s, e) in held {
        if out.len() >= n {
            break;
        }
        let mut cur = s;
        while out.len() < n {
            let next = (cur + avg).min(e);
            // 剩余不足 avg → 切不出，整片保留，换下一片。
            if next >= e {
                out.push((cur, e));
                break;
            }
            out.push((cur, next));
            cur = next;
        }
    }
    out
}

/// 前置：面板建齐（镜像按 settings 注册表链 + 直连池）。镜像建连失败跳过，不交半就绪面板。
async fn ensure_panel(host: &str, chain_host: &str, log: &LogFn) -> ChannelPanel {
    let mut channels = Vec::new();
    // 各家并行建连，单家预算 8s 不会串行叠加成几十秒。
    let connects = futures_util::future::join_all(
        pool::mirror_chain(chain_host)
            .into_iter()
            .take(MIRROR_CAP)
            .map(|mirror| async move {
                let result = builder::connect(&mirror, log).await;
                (mirror, result)
            }),
    )
    .await;
    for (mirror, result) in connects {
        match result {
            Ok(up) => channels.push(Channel {
                key: mirror.clone(),
                kind: ChannelKind::Mirror { base: mirror, up },
            }),
            Err(e) => (log)(&format!("[派发器] 镜像 {mirror} 建连跳过({e})")),
        }
    }
    // 直连只要一条：h2 多流复用，不按 host 分档、不多 IP 补建。
    let key = mirror::direct_load_key(chain_host);
    for up in pool::gather_channels(host, 1, log).await {
        channels.push(Channel {
            key: key.clone(),
            kind: ChannelKind::Direct(up),
        });
    }
    ChannelPanel { channels }
}

/// 起一片 206 流：镜像走 h2_send（URI 已由 mirror_request 展开成镜像完整地址），直连走 fetch_segment。
/// 逐片 charge，206 后挂帧记账，guard 随 body 存活到消费完。
async fn fetch_one(
    ch: Channel,
    out: Arc<hyper::Request<BoxBody>>,
    orig_url: Arc<String>,
    tpl: Tpl,
    base: u64,
    from: u64,
    to: u64,
) -> Result<FetchOk, String> {
    let (s, e) = (base + from, base + to);
    let load = mirror::mirror_load(&ch.key);
    let mut guard = LoadGuard::charge(load.clone(), to - from, true);
    let (body, headers) = match ch.kind {
        ChannelKind::Mirror { base: mirror, up } => {
            let mut req = mirror::mirror_request(&out, &mirror, &orig_url)?;
            let hv = HeaderValue::from_str(&format!("bytes={s}-{}", e - 1))
                .map_err(|err| err.to_string())?;
            req.headers_mut().insert(http::header::RANGE, hv);
            let resp = tokio::time::timeout(
                FETCH_TIMEOUT,
                upstream::h2_send(&up, &req, &None::<Bytes>),
            )
            .await
            .map_err(|_| "镜像段响应头超时".to_string())??;
            if resp.status() != StatusCode::PARTIAL_CONTENT {
                return Err(format!("镜像段回 {}", resp.status()));
            }
            merge::check_segment_start(
                resp.headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok()),
                s,
            )?;
            let (parts, body) = resp.into_parts();
            (body, parts.headers)
        }
        ChannelKind::Direct(up) => {
            let (body, hs) = direct_split::fetch_segment(&up, &tpl, s, e).await?;
            (body, hs)
        }
    };
    guard = guard.segment_from(Instant::now());
    let ramp = load.ramp_ms.load(Ordering::Relaxed);
    // 逐帧归还记账（LoadGuard 随 body 存活，Drop 清残余）。
    let st = (body, guard);
    let body = BoxBody::new(http_body_util::StreamBody::new(
        futures_util::stream::unfold(st, |mut st| async move {
        match http_body_util::BodyExt::frame(&mut st.0).await {
            Some(Ok(frame)) => {
                let n = frame.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                st.1.on_frame(n);
                Some((Ok(frame), st))
            }
            Some(Err(e)) => Some((Err(e), st)),
            None => None,
        }
        }),
    ));
    Ok(FetchOk {
        from,
        to,
        body,
        owner: ch.key,
        ramp,
        headers,
    })
}

struct FetchOk {
    from: u64,
    to: u64,
    body: BoxBody,
    owner: String,
    ramp: u64,
    headers: HeaderMap,
}

enum Fed {
    Ok { idx: usize, got: FetchOk },
    Err { idx: usize, from: u64, to: u64, err: String },
}

struct DriveState {
    mb: MergeBody,
    panel: ChannelPanel,
    idle: Vec<usize>,
    held: VecDeque<(u64, u64)>,
    tx: tokio::sync::mpsc::Sender<Fed>,
    rx: tokio::sync::mpsc::Receiver<Fed>,
    out: Arc<hyper::Request<BoxBody>>,
    orig_url: Arc<String>,
    tpl: Tpl,
    base: u64,
    log: LogFn,
    last_bytes: HashMap<String, u64>,
    sent_at: HashMap<usize, Instant>,
    /// 段起点 → 上次动刀时刻，切尾防抖。
    cut_last: HashMap<u64, Instant>,
    /// 通道 idx → 冷却到期时刻：限流/404 后本拍不再派它。
    cooldown: HashMap<usize, Instant>,
    /// 段 → 下次允许重派时刻与连续失败次数，防同一段风暴式重试。
    retry_at: HashMap<(u64, u64), Instant>,
    fails: HashMap<(u64, u64), u32>,
    pending: usize,
    dead: u8,
}

/// 起流结果回执：成功喂 MergeBody，失败把坑交回握持队列，通道转闲。
fn apply_fed(st: &mut DriveState, msg: Fed, now: Instant) {
    st.pending = st.pending.saturating_sub(1);
    match msg {
        Fed::Ok { idx, got } => {
            // 成功即清失败记忆，下次同区间重新计数。
            st.fails.remove(&(got.from, got.to));
            st.retry_at.remove(&(got.from, got.to));
            // 极快完成拿不到 350ms 稳态窗口：用首片耗时算速度样本喂 ECT。
            if let Some(t0) = st.sent_at.remove(&idx) {
                let ms = t0.elapsed().as_millis() as u64;
                if ms > 0 && ms < 350 {
                    let bps = timer::quick_done_bps(got.to - got.from, ms);
                    mirror::note_steady(&got.owner, bps as f64);
                }
            }
            st.mb.feed(got.from, got.to, now, got.body, got.owner, got.ramp);
            st.idle.push(idx);
        }
        Fed::Err { idx, from, to, err } => {
            st.sent_at.remove(&idx);
            // 同一段连续失败：延迟重派，300ms 起翻倍，封顶 5s，止住风暴。
            let fails = st.fails.entry((from, to)).or_insert(0);
            *fails += 1;
            let n = *fails;
            if n >= 2 {
                let shift = (n.min(4) - 2).min(8);
                let backoff = RETRY_BASE.saturating_mul(1u32 << shift).min(RETRY_MAX);
                st.retry_at.insert((from, to), now + backoff);
            }
            // 通道冷却：限流类（h2 过量负载）停 5s，404 停 30s，其余 500ms。
            let cd = if err.contains("too_many_internal_resets") || err.contains("流配额") {
                CD_LIMIT
            } else if err.contains("404") {
                CD_NOT_FOUND
            } else {
                CD_FAIL
            };
            st.cooldown.insert(idx, now + cd);
            (st.log)(&format!(
                "[派发器] [{from}..{to}) 起流失败({err}), 通道冷却 {}ms, 回握持队列",
                cd.as_millis()
            ));
            st.mb.retry_fill(from, to);
            st.idle.push(idx);
        }
    }
}

/// 切尾器一拍：读段级面板 → 抢占/shed/对半切 → 统一走 `merge::cut`。
/// 切下的尾由 merge 排进 fill，驱动循环 take_fill 回握持队列，走 n/m 重派。
fn run_cutter(st: &mut DriveState, now: Instant) {
    let views = st.mb.cut_views();
    // 最优取活段/已完成段的最快稳态样本；没有样本时只有抢占规则能动刀。
    let mut best = 0.0f64;
    for v in &views {
        if !v.done {
            if let Some(r) = v.rate {
                if r > best {
                    best = r;
                }
            }
        }
    }
    let policy = cutter::Policy::default();
    // 最大未完成段优先：大段拖尾最重，先处理它。
    let mut ordered = views;
    ordered.sort_by_key(|v| std::cmp::Reverse(v.end.saturating_sub(v.pos)));
    for v in ordered {
        if st
            .cut_last
            .get(&v.start)
            .is_some_and(|t| now.saturating_duration_since(*t) < CUT_COOLDOWN)
        {
            continue;
        }
        let Some(c) = cutter::decide(&v, best, now, &policy) else {
            continue;
        };
        if let Some((at, old_end)) = st.mb.cut(v.start, c.at) {
            st.cut_last.insert(v.start, now);
            let why = match c.reason {
                cutter::Reason::Preempt => "抢占",
                cutter::Reason::Shed => "shed 慢腿",
                cutter::Reason::Halve => "对半切",
            };
            (st.log)(&format!(
                "[切尾器] {why} [{start}..{end}) 刀口 {at}, 尾 [{at}..{tail}) 回握持",
                start = v.start,
                end = v.end,
                tail = old_end
            ));
        }
    }
}

/// 驱动循环：先收结果 → 稳态落定 → 切尾 → n/m 派发 → 冻结本拍跳过 → 泵数据/体检。
fn drive(st: DriveState) -> BoxBody {
    let stream = unfold(st, move |mut st| {
        async move {
            loop {
                let now = Instant::now();
                // 冷却/重派延迟到期即清，下一拍自然恢复可用。
                st.cooldown.retain(|_, t| now < *t);
                st.retry_at.retain(|_, t| now < *t);
                // 补发坑回到握持队列，走同一套 n/m 调度，不另开路径。
                while let Some(seg) = st.mb.take_fill() {
                    st.held.push_back(seg);
                }
                while let Ok(msg) = st.rx.try_recv() {
                    apply_fed(&mut st, msg, now);
                }
                for (owner, rate) in st.mb.take_steady_events() {
                    mirror::note_steady(&owner, rate);
                }
                // 切尾器：三规则动刀，切下的尾本拍就回握持队列。
                run_cutter(&mut st, now);
                while let Some(seg) = st.mb.take_fill() {
                    st.held.push_back(seg);
                }
                // 冻结通道只本拍跳过，不从面板永久剔除：切尾器会处理它的段，
                // 流归零（片下完）后下一拍自然恢复可派。
                let mut skip = std::collections::HashSet::new();
                for &i in &st.idle {
                    let ch = &st.panel.channels[i];
                    let load = mirror::mirror_load(&ch.key);
                    let b = detector::bytes(&load);
                    let prev = *st.last_bytes.entry(ch.key.clone()).or_insert(b);
                    st.last_bytes.insert(ch.key.clone(), b);
                    if detector::frozen(&load, prev, b) {
                        skip.insert(i);
                    }
                }
                if !skip.is_empty() {
                    (st.log)(&format!("[派发器] {} 条通道冻结, 本拍跳过", skip.len()));
                }
                // 全冻结时不能把请求吊死：仍放行一条，由切尾器继续盯它的段。
                if skip.len() == st.idle.len() {
                    if let Some(&i) = st.idle.first() {
                        skip.remove(&i);
                    }
                }
                let mut candidates: Vec<usize> = st
                    .idle
                    .iter()
                    .copied()
                    .filter(|i| !skip.contains(i))
                    .filter(|i| st.cooldown.get(i).map_or(true, |t| now >= *t))
                    .collect();
                // 失败过的段按退避时间放行，没到点的继续等。
                let ready: Vec<(u64, u64)> = st
                    .held
                    .iter()
                    .copied()
                    .filter(|seg| st.retry_at.get(seg).map_or(true, |t| now >= *t))
                    .collect();
                // n/m 调度：按 ECT 排序挑静止通道，逐片起流；charge 在 fetch_one 内做。
                if !candidates.is_empty() && !ready.is_empty() {
                    let n = candidates.len();
                    let batch = schedule(ready, n);
                    for seg in &batch {
                        st.held.retain(|h| h != seg);
                    }
                    candidates.sort_by_key(|&i| {
                        timer::ect_score(
                            &mirror::mirror_load(&st.panel.channels[i].key),
                            batch.first().map(|&(s, e)| e - s).unwrap_or(0),
                        )
                    });
                    for (from, to) in batch {
                        if candidates.is_empty() {
                            break;
                        }
                        let idx = candidates.remove(0);
                        let ch = st.panel.channels[idx].clone();
                        let out = st.out.clone();
                        let url = st.orig_url.clone();
                        let tpl = st.tpl.clone();
                        let base = st.base;
                        let tx = st.tx.clone();
                        st.pending += 1;
                        st.sent_at.insert(idx, Instant::now());
                        tokio::spawn(async move {
                            let t = Instant::now();
                            let msg = match tokio::time::timeout(
                                FETCH_TIMEOUT,
                                fetch_one(ch, out, url, tpl, base, from, to),
                            )
                            .await
                            {
                                Ok(Ok(got)) => Fed::Ok { idx, got },
                                Ok(Err(err)) => Fed::Err {
                                    idx,
                                    from,
                                    to,
                                    err,
                                },
                                Err(_) => Fed::Err {
                                    idx,
                                    from,
                                    to,
                                    err: format!("起流超时 {}ms", t.elapsed().as_millis()),
                                },
                            };
                            if matches!(msg, Fed::Err { .. }) {
                                tokio::time::sleep(RETRY_BACKOFF).await;
                            }
                            let _ = tx.send(msg).await;
                        });
                    }
                }
                // 全无在途、握持也空但没交完 → 失败收尾，别吊死请求。
                if st.pending == 0 && st.held.is_empty() && st.mb.sent() < st.mb.total() {
                    st.dead += 1;
                    if st.dead >= 10 {
                        (st.log)(&format!(
                            "[派发器] 片源耗尽 {}/{}, 放弃",
                            st.mb.sent(),
                            st.mb.total()
                        ));
                        return Some((
                            Err(std::io::Error::other("派发器片源耗尽")),
                            st,
                        ));
                    }
                } else {
                    st.dead = 0;
                }
                let wake = tokio::select! {
                    Some(msg) = st.rx.recv() => Wake::Fed(msg),
                    r = tokio::time::timeout(TICK, std::future::poll_fn(|cx| {
                        hyper::body::Body::poll_frame(std::pin::Pin::new(&mut st.mb), cx)
                    })) => match r {
                        Ok(polled) => Wake::Frame(polled),
                        Err(_) => Wake::Tick,
                    },
                };
                match wake {
                    Wake::Fed(msg) => apply_fed(&mut st, msg, now),
                    Wake::Frame(Some(Ok(f))) => return Some((Ok(f), st)),
                    Wake::Frame(Some(Err(e))) => return Some((Err(e), st)),
                    Wake::Frame(None) if st.mb.sent() >= st.mb.total() => return None,
                    Wake::Frame(None) | Wake::Tick => {}
                }
            }
        }
    });
    BoxBody::new(http_body_util::StreamBody::new(stream))
}

enum Wake {
    Fed(Fed),
    Frame(Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>),
    Tick,
}

/// 请求体不可克隆，起流只借方法/URI/头，复制一份空体请求给各片共用。
fn owned_request(out: &hyper::Request<BoxBody>) -> hyper::Request<BoxBody> {
    let mut b = hyper::Request::builder().method(out.method()).uri(out.uri());
    for (k, v) in out.headers() {
        b = b.header(k.clone(), v.clone());
    }
    b.body(protocol::empty_body()).expect("请求构造")
}

/// 无 Range 大文件：探针已得总长，面板建齐后切 32 片进握持队列。
pub(crate) async fn dispatch_no_range(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    chain_host: &str,
    total: u64,
) -> Option<hyper::Response<BoxBody>> {
    let panel = ensure_panel(host, chain_host, log).await;
    if panel.channels.is_empty() {
        return None;
    }
    let segs = merge::split_even(0, total, LARGE_SEGS);
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let st = DriveState {
        mb: MergeBody::new(Vec::new(), total),
        idle: (0..panel.channels.len()).collect(),
        held: segs.into_iter().collect(),
        tx,
        rx,
        out: Arc::new(owned_request(out)),
        orig_url: Arc::new(format!("https://{host}{}", path_of(out.uri()))),
        tpl: Tpl::of(out),
        base: 0,
        log: log.clone(),
        last_bytes: HashMap::new(),
        sent_at: HashMap::new(),
        cut_last: HashMap::new(),
        cooldown: HashMap::new(),
        retry_at: HashMap::new(),
        fails: HashMap::new(),
        pending: 0,
        dead: 0,
        panel,
    };
    let body = drive(st);
    hyper::Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_LENGTH, total)
        .header(http::header::ACCEPT_RANGES, "bytes")
        .body(body)
        .ok()
}

/// 单字节探针拿文件总长（Range 已知起点，不探区间大小）。失败回原链路。
pub(super) async fn probe_total(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    base: u64,
) -> Option<u64> {
    let up = pool::gather_channels(host, 1, log).await.into_iter().next()?;
    let req = Tpl::of(out).build(base, base + 1).ok()?;
    let resp = tokio::time::timeout(
        FETCH_TIMEOUT,
        upstream::h2_send(&up, &req, &None::<Bytes>),
    )
    .await
    .ok()?
    .ok()?;
    if resp.status() != StatusCode::PARTIAL_CONTENT {
        return None;
    }
    let cr = resp
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok());
    match super::pool::parse_total(cr, None) {
        super::pool::Probe::Total(t) => Some(t),
        super::pool::Probe::Unknown => None,
    }
}

/// 带 Range：大小已知，先确保面板就绪；外部下载器单段直回，内部代理多片合并回 206。
pub(crate) async fn dispatch_range(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    chain_host: &str,
    base: u64,
    len: u64,
    source: Source,
) -> Option<hyper::Response<BoxBody>> {
    let total = probe_total(log, out, host, base).await?;
    let panel = ensure_panel(host, chain_host, log).await;
    if panel.channels.is_empty() {
        return None;
    }
    let orig_url = Arc::new(format!("https://{host}{}", path_of(out.uri())));
    let tpl = Tpl::of(out);
    if source == Source::ExternalDownloader {
        // 下载器一段一请求：按 ECT 挑一条通道整段拉回，不进 merge。
        let mut order: Vec<usize> = (0..panel.channels.len()).collect();
        order.sort_by_key(|&i| {
            timer::ect_score(&mirror::mirror_load(&panel.channels[i].key), len)
        });
        let idx = order[0];
        let got = tokio::time::timeout(
            FETCH_TIMEOUT,
            fetch_one(
                panel.channels[idx].clone(),
                Arc::new(owned_request(out)),
                orig_url,
                tpl,
                base,
                0,
                len,
            ),
        )
        .await
        .ok()?
        .ok()?;
        let builder = direct_split::copy_response_headers(
            hyper::Response::builder().status(StatusCode::PARTIAL_CONTENT),
            &got.headers,
        );
        return builder
            .header(
                "content-range",
                format!("bytes {}-{}/{total}", base, base + len - 1),
            )
            .header(http::header::CONTENT_LENGTH, len)
            .body(got.body)
            .ok();
    }
    // 内部代理：MergeBody 按字节序把整段合并成一个 206。
    // 带 Range：整段交给 n/m，不预切。m=1、n>1 时 avg=len，切不出，整片派。
    let segs = vec![(0, len)];
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let st = DriveState {
        mb: MergeBody::new(Vec::new(), len),
        idle: (0..panel.channels.len()).collect(),
        held: segs.into_iter().collect(),
        tx,
        rx,
        out: Arc::new(owned_request(out)),
        orig_url,
        tpl,
        base,
        log: log.clone(),
        last_bytes: HashMap::new(),
        sent_at: HashMap::new(),
        cut_last: HashMap::new(),
        cooldown: HashMap::new(),
        retry_at: HashMap::new(),
        fails: HashMap::new(),
        pending: 0,
        dead: 0,
        panel,
    };
    let body = drive(st);
    hyper::Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(
            "content-range",
            format!("bytes {}-{}/{total}", base, base + len - 1),
        )
        .header(http::header::CONTENT_LENGTH, len)
        .header(http::header::ACCEPT_RANGES, "bytes")
        .body(body)
        .ok()
}
