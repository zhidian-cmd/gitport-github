//! 派发器（阶段②）：面板就绪后做 n/m 调度 + 二次切片，逐片按 ECT 挑通道起 206 流，
//! 内部代理来源进 MergeBody 按字节序交付；外部下载器来源单流直回（下载器自己按 Range 拼）。
//! 不探大小、不建通道：面板由 pool/builder 前置建齐后才进这里。
use super::{
    crew,
    direct::{self, Tpl},
    ect,
    merge::{self, MergeBody},
    pool::{self, Channel, ChannelGuard, ChannelKind, ChannelPanel},
};
use super::super::path_of;
use super::cutter;
use crate::server::{
    protocol::{self, BoxBody},
    upstream,
};
use crate::pool::gather_channels;
use crate::util::LogFn;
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
/// 起流头预算与驱动刷新间隔。
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(100);
/// 通道冷却：限流类错误短暂停，404 这类明确不可用停久一点。
const CD_LIMIT: Duration = Duration::from_secs(5);
const CD_NOT_FOUND: Duration = Duration::from_secs(30);
const CD_FAIL: Duration = Duration::from_millis(500);
/// 同一段连续失败后的重派延迟：300ms 起，翻倍，封顶 5s。
const RETRY_BASE: Duration = Duration::from_millis(300);
const RETRY_MAX: Duration = Duration::from_secs(5);
/// 有在途流但 1s 没帧 = 体流装死，结算样本记 0。
const STALL_SAMPLE_US: u64 = 1_000_000;
/// 切尾器评估节奏：500ms 一拍，切一次即待机。
const CUT_EVAL_EVERY: Duration = Duration::from_millis(500);

/// n/m 调度（方案文档派发器③）：n=静止通道数，m=手中未派片数。
/// - m≥n：取字节最大的前 n 片整片派出，其余继续握持。
/// - m<n：avg=总字节÷通道数，从最大片起按 avg 二次切——保证每个通道有一片可测速
///   （外部下载器给的片一般不够，池切的 32 片足够）。无任何门槛：切出的子片可以
///   多于 n，派发循环派得出多少算多少，余片回握持队列等下一拍，一个字节不丢。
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
    // avg≥1 是除法语义（total<n 时兜住零长度死循环），不是策略门槛。
    let avg = (total / n as u64).max(1);
    let mut out = Vec::new();
    for (s, e) in held {
        let mut cur = s;
        while e - cur > avg {
            out.push((cur, cur + avg));
            cur += avg;
        }
        out.push((cur, e));
    }
    out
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
    log: &LogFn,
) -> Result<FetchOk, String> {
    let (s, e) = (base + from, base + to);
    let load = pool::load_of(&ch.key);
    let mut guard = ChannelGuard::charge(load.clone(), to - from, true);
    let (body, headers) = match ch.kind {
        ChannelKind::Mirror { base: mirror, up } => {
            let mut req = crew::mirror_request(&out, &mirror, &orig_url)?;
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
            let (body, hs) = direct::fetch_segment(&up, &tpl, s, e, log).await?;
            (body, hs)
        }
    };
    guard = guard.segment_from(Instant::now());
    // 逐帧归还记账（ChannelGuard 随 body 存活，Drop 清残余）。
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
        headers,
    })
}

struct FetchOk {
    from: u64,
    to: u64,
    body: BoxBody,
    owner: String,
    headers: HeaderMap,
}

enum Fed {
    Ok { idx: usize, got: FetchOk },
    Err { idx: usize, from: u64, to: u64, err: String },
    /// 看门狗重拨的回执：成功新通道进面板，失败只记日志（只拨一次）。
    Redialed { base: String, up: Result<upstream::H2Upstream, String> },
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
    sent_at: HashMap<usize, Instant>,
    /// 上次切尾器评估时刻：500ms 一拍，切一次即待机。
    last_cut_eval: Instant,
    /// 校准切尾已做过：第一个稳态窗按公式切这一次，之后慢不切。
    calibrated: bool,
    /// 通道 idx → 冷却到期时刻：限流/404 后本拍不再派它。
    cooldown: HashMap<usize, Instant>,
    /// 段 → 下次允许重派时刻与连续失败次数，防同一段风暴式重试。
    retry_at: HashMap<(u64, u64), Instant>,
    fails: HashMap<(u64, u64), u32>,
    /// 通道 key → 上次看门狗重拨时刻：一条停滞期只拨一次，防风暴。
    redialed: HashMap<String, Instant>,
    pending: usize,
}

/// 起流结果回执：成功喂 MergeBody，失败把坑交回握持队列，通道转闲。
fn apply_fed(st: &mut DriveState, msg: Fed, now: Instant) {
    match msg {
        Fed::Ok { idx, got } => {
            st.pending = st.pending.saturating_sub(1);
            // 成功即清失败记忆，下次同区间重新计数。
            st.fails.remove(&(got.from, got.to));
            st.retry_at.remove(&(got.from, got.to));
            // 诊断：起流回执的区间与 owner，和段 EOF 日志对得上。
            (st.log)(&format!(
                "[起流OK] [{}..{}) 区间{}B owner={}",
                got.from,
                got.to,
                got.to - got.from,
                got.owner
            ));
            // 极快完成拿不到 350ms 稳态窗口：用首片耗时算速度样本喂 ECT。
            // 同一耗时写进面板读数（done_ms / quick_done），口径与速度样本一致。
            if let Some(t0) = st.sent_at.remove(&idx) {
                let ms = t0.elapsed().as_millis() as u64;
                let load = pool::load_of(&got.owner);
                load.done_ms.store(ms, Ordering::Relaxed);
                let quick = ms > 0 && ms < 350;
                load.quick_done.store(quick, Ordering::Relaxed);
                if quick {
                    let bps = ect::quick_done_bps(got.to - got.from, ms);
                    pool::note_steady(&got.owner, bps as f64);
                }
            }
            st.mb.feed(got.from, got.to, now, got.body, got.owner);
            st.idle.push(idx);
        }
        Fed::Err { idx, from, to, err } => {
            st.pending = st.pending.saturating_sub(1);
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
            // 诊断日志：带通道名 + 第几次失败 + 区间长度，看清是哪条镜像/直连失败的。
            let ch_key = st
                .panel
                .channels
                .get(idx)
                .map(|c| c.key.as_str())
                .unwrap_or("?");
            (st.log)(&format!(
                "[派发器] [{from}..{to}) 第{n}次失败({err}) 通道={ch_key} 区间{}B, 冷却 {}ms, 回握持队列",
                to - from,
                cd.as_millis()
            ));
            st.mb.retry_fill(from, to);
            st.idle.push(idx);
        }
        Fed::Redialed { base, up } => match up {
            Ok(h2) => {
                // 新通道按 url#id 命名：同镜像第 n+1 条，参与下一拍 ECT 竞速。
                let n = st
                    .panel
                    .channels
                    .iter()
                    .filter(|c| c.key == base || c.key.starts_with(&format!("{base}#")))
                    .count();
                let key = if n == 0 {
                    base.clone()
                } else {
                    format!("{base}#{}", n + 1)
                };
                st.panel.channels.push(Channel {
                    key: key.clone(),
                    kind: ChannelKind::Mirror { base: base.clone(), up: h2 },
                });
                st.idle.push(st.panel.channels.len() - 1);
                (st.log)(&format!(
                    "[看门狗] {base} 曾停滞 1s, 重拨新通道 {key} 进面板"
                ));
            }
            Err(e) => {
                (st.log)(&format!("[看门狗] {base} 重拨失败({e}), 只拨一次不再重试"));
            }
        },
    }
}

/// 切尾器评估（每 500ms 一拍，切一次即待机到下一拍；慢不切，慢归 ECT 管）：
/// 看门狗逐通道查 1s 停包叫 crew 重拨；故障段（2s 没首帧/没字节）至多切一个，
/// 统一走 `merge::cut`，切下的尾由 merge 排进 fill，驱动循环 take_fill 回握持队列重派。
fn run_cutter(st: &mut DriveState, now: Instant) {
    if now.saturating_duration_since(st.last_cut_eval) < CUT_EVAL_EVERY {
        return;
    }
    st.last_cut_eval = now;
    let views = st.mb.cut_views();
    let policy = cutter::Policy::default();
    // 看门狗：通道 1s 没收到包 → 通知 crew 重拨该镜像一次（冷却期内不重拨）。
    for v in &views {
        if v.done {
            continue;
        }
        let last = st.redialed.get(&v.owner).copied();
        if !cutter::watchdog_due(v.stalled, last, now, &policy) {
            continue;
        }
        // 直连通道由池自管，不重拨；镜像 key 可能带 #id，剥回 base。
        if v.owner.starts_with("direct/") {
            continue;
        }
        let base = v.owner.split('#').next().unwrap_or(&v.owner).to_string();
        st.redialed.insert(v.owner.clone(), now);
        let tx = st.tx.clone();
        let log = st.log.clone();
        tokio::spawn(async move {
            let up = crew::connect(&base, &log).await;
            let _ = tx.send(Fed::Redialed { base, up }).await;
        });
    }
    // 故障切尾：只认"没首帧/没字节"，至多切一个，切完本拍待机。
    for v in &views {
        let Some(c) = cutter::decide(v, now, &policy) else {
            continue;
        };
        if let Some((at, old_end)) = st.mb.cut(v.start, c.at) {
            (st.log)(&format!(
                "[切尾器] 故障切尾 [{start}..{end}) 刀口 {at}, 尾 [{at}..{tail}) 回握持",
                start = v.start,
                end = v.end,
                tail = old_end
            ));
            break;
        }
    }
}

/// 校准切尾（一次性）：第一个稳态窗落定时派发器还没有 ECT 参考数据（首轮是并列轮转盲派），
/// 按公式切这一次：C = (R − P·V_slow) × V_fast/(V_fast+V_slow)，P=最快通道爬坡秒。
/// 只比一次，之后慢不切，刀只认故障；速度并列全无差距就不切。
fn calibrate(st: &mut DriveState, _now: Instant) {
    let views = st.mb.cut_views();
    // 基准 = 已交卷通道的最快稳态速度（含提前下完的），爬坡取它的。
    let mut fastest = 0.0f64;
    let mut fastest_ramp = 0u64;
    for v in &views {
        let cst = pool::load_of(&v.owner);
        let r = cst.steady_rate_bps.load(Ordering::Relaxed) as f64;
        if r > fastest {
            fastest = r;
            fastest_ramp = cst.ramp_ms.load(Ordering::Relaxed);
        }
    }
    if fastest <= 0.0 {
        return;
    }
    let p_sec = fastest_ramp as f64 / 1000.0;
    for v in &views {
        if v.done || v.cut {
            continue;
        }
        let cst = pool::load_of(&v.owner);
        let v_slow = cst.steady_rate_bps.load(Ordering::Relaxed) as f64;
        if v_slow <= 0.0 || v_slow >= fastest {
            continue; // 未交卷 / 并列最快：不动
        }
        let Some(cut_bytes) =
            cutter::calibration_cut(v.end.saturating_sub(v.pos), v_slow, fastest, p_sec)
        else {
            continue;
        };
        if cut_bytes == 0 {
            continue;
        }
        if st.mb.cut(v.start, v.end - cut_bytes).is_some() {
            (st.log)(&format!(
                "[切尾器] 校准切尾 [{start}..{end}) 刀口 {at}, 尾 [{at}..{tail}) 回握持 (留 {kept}KB 原地跑)",
                start = v.start,
                end = v.end,
                at = v.end - cut_bytes,
                tail = v.end,
                kept = (v.end - cut_bytes - v.pos) / 1024
            ));
        }
    }
}

/// 驱动循环：先收结果 → 稳态落定 → 切尾 → n/m 派发（ECT 排序）→ 泵数据/体检。
fn drive(st: DriveState) -> BoxBody {
    let stream = unfold(st, move |mut st| {
        async move {
            loop {
                let now = Instant::now();
                // 冷却/重派延迟到期即清，下一拍自然恢复可用。
                st.cooldown.retain(|_, t| now < *t);
                st.retry_at.retain(|_, t| now < *t);
                // 结算：活跃通道的平滑速度进 EWMV，振荡率落字典（节奏账本自管，500ms 一个样本）。
                // 有在途流但 1s 没帧 = 体流装死：这窗样本记 0，方差断崖、惩罚顶格，ECT 当场排后。
                for ch in &st.panel.channels {
                    let cst = pool::load_of(&ch.key);
                    let stalled = pool::active(&cst) && cst.hub.gap_us(now) > STALL_SAMPLE_US;
                    cst.hub.settle_stalled_if_due(stalled);
                }
                // 补发坑回到握持队列，走同一套 n/m 调度，不另开路径。
                while let Some(seg) = st.mb.take_fill() {
                    st.held.push_back(seg);
                }
                while let Ok(msg) = st.rx.try_recv() {
                    apply_fed(&mut st, msg, now);
                }
                let steady = st.mb.take_steady_events();
                for (owner, rate) in &steady {
                    pool::note_steady(owner, *rate);
                }
                // 第一个 500ms 窗落定 → 按公式校准切这一次（首轮派发没有 ECT 参考数据）。
                // 切过即锁死，之后慢不切，刀只认故障。
                if !st.calibrated && !steady.is_empty() {
                    calibrate(&mut st, now);
                }
                // 切尾器：三规则动刀，切下的尾本拍就回握持队列。
                run_cutter(&mut st, now);
                while let Some(seg) = st.mb.take_fill() {
                    st.held.push_back(seg);
                }
                // 通道选择只靠 ECT：卡住的通道在途字节/爬坡高、得分大，自然排后面。
                // 不再单独判"冻结跳过"——切尾器另看段级停滞，两者职责不重叠。
                let mut candidates: Vec<usize> = st
                    .idle
                    .iter()
                    .copied()
                    .filter(|i| st.cooldown.get(i).map_or(true, |t| now >= *t))
                    // 静止 = 面板读出没流在跑；idle 是收完回执的名单，两者都满足才算可派。
                    .filter(|i| !pool::active(&pool::load_of(
                        &st.panel.channels[*i].key,
                    )))
                    .collect();
                // 失败过的段按退避时间放行，没到点的继续等。
                let ready: Vec<(u64, u64)> = st
                    .held
                    .iter()
                    .copied()
                    .filter(|seg| st.retry_at.get(seg).map_or(true, |t| now >= *t))
                    .collect();
                // n/m 调度：按 ECT 排序挑静止通道，逐片起流；charge 在 fetch_one 内做。
                // 二次切分可能切出多于通道数的子片：派得出多少算多少，余片回握持队列。
                if !candidates.is_empty() && !ready.is_empty() {
                    let n = candidates.len();
                    let batch = schedule(ready.clone(), n);
                    for seg in &ready {
                        st.held.retain(|h| h != seg);
                    }
                    candidates.sort_by_key(|&i| {
                        ect::ect_score(
                            &pool::load_of(&st.panel.channels[i].key),
                            batch.first().map(|&(s, e)| e - s).unwrap_or(0),
                        )
                    });
                    let mut pieces = batch.into_iter();
                    for (from, to) in pieces.by_ref() {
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
                        let log = st.log.clone();
                        st.pending += 1;
                        st.sent_at.insert(idx, Instant::now());
                        tokio::spawn(async move {
                            let t = Instant::now();
                            let msg = match tokio::time::timeout(
                                FETCH_TIMEOUT,
                                fetch_one(ch, out, url, tpl, base, from, to, &log),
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
                            let _ = tx.send(msg).await;
                        });
                    }
                    for piece in pieces {
                        st.held.push_back(piece);
                    }
                }
                // 不设"无进展就放弃"的兜底：有洞必有坑在队列/在途/活段（queue_fill 五条
                // 产生源全审计过），卡流的恢复归切尾器抢占与看门狗重拨，误伤健康流的事不再干。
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
    let panel = super::pool::ensure_channels(host, chain_host, log).await;
    if panel.channels.is_empty() {
        // 面板建不出来：先用单流直发试一次（原请求原样发），失败再回原链路。
        (log)(&format!("[派发器] {host} 面板空, 单流直发兜底"));
        return super::pool::probe_direct(log, out, host).await;
    }
    let segs = merge::split_even(0, total, LARGE_SEGS);
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let st = DriveState {
        mb: MergeBody::new(Vec::new(), total).with_log(log.clone()),
        idle: (0..panel.channels.len()).collect(),
        held: segs.into_iter().collect(),
        tx,
        rx,
        out: Arc::new(owned_request(out)),
        orig_url: Arc::new(format!("https://{host}{}", path_of(out.uri()))),
        tpl: Tpl::of(out),
        base: 0,
        log: log.clone(),
        sent_at: HashMap::new(),
        last_cut_eval: Instant::now(),
        calibrated: false,
        cooldown: HashMap::new(),
        retry_at: HashMap::new(),
        fails: HashMap::new(),
        redialed: HashMap::new(),
        pending: 0,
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
    let up = gather_channels(host, 1, log).await.into_iter().next()?;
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

/// 带 Range：大小已知，先确保面板就绪；切分器 m/n 二次切分——
/// 切得动（每通道分摊 ≥16KB）→ 子片打上自家切片标记进合并管线，多通道并行、
/// MergeBody 按字节序合并回一个 206（切尾器/看门狗片内值班）；
/// 切不动 → 无标记整片放过，单流直回（保留上游自己的响应头，下载器续传的 etag 靠它）。
pub(crate) async fn dispatch_range(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    chain_host: &str,
    base: u64,
    len: u64,
) -> Option<hyper::Response<BoxBody>> {
    // 不探文件总长：派发器只需区间长度 len，响应头分母写 *（HTTP 允许未知总长）。
    let panel = super::pool::ensure_channels(host, chain_host, log).await;
    if panel.channels.is_empty() {
        // 面板建不出来：先用单流直发试一次（原请求原样发），失败再回原链路。
        (log)(&format!("[派发器] {host} 面板空, 单流直发兜底"));
        return super::pool::probe_direct(log, out, host).await;
    }
    let orig_url = Arc::new(format!("https://{host}{}", path_of(out.uri())));
    let tpl = Tpl::of(out);
    // 切分器：m/n 二次切分。子片的"自家切片标记"就是这片出自切分器这件事本身，
    // 有标记进合并管线，整片没标记直接放过——派发器不分支，切不切是 m/n 机械判断。
    let pieces = schedule(vec![(0, len)], panel.channels.len());
    if pieces.len() <= 1 {
        // 无标记整片放过：单流直回，按 ECT 挑一条通道，上游自己的头原样带回。
        let mut order: Vec<usize> = (0..panel.channels.len()).collect();
        order.sort_by_key(|&i| {
            ect::ect_score(&pool::load_of(&panel.channels[i].key), len)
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
                log,
            ),
        )
        .await
        .ok()?
        .ok()?;
        let builder = direct::copy_response_headers(
            hyper::Response::builder().status(StatusCode::PARTIAL_CONTENT),
            &got.headers,
        );
        return builder
            .header(
                "content-range",
                format!("bytes {}-{}/*", base, base + len - 1),
            )
            .header(http::header::CONTENT_LENGTH, len)
            .body(got.body)
            .ok();
    }
    // 有标记的子片进合并管线：MergeBody 按字节序合并成一个 206。
    let segs = pieces;
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let st = DriveState {
        mb: MergeBody::new(Vec::new(), len).with_log(log.clone()),
        idle: (0..panel.channels.len()).collect(),
        held: segs.into_iter().collect(),
        tx,
        rx,
        out: Arc::new(owned_request(out)),
        orig_url,
        tpl,
        base,
        log: log.clone(),
        sent_at: HashMap::new(),
        last_cut_eval: Instant::now(),
        calibrated: false,
        cooldown: HashMap::new(),
        retry_at: HashMap::new(),
        fails: HashMap::new(),
        redialed: HashMap::new(),
        pending: 0,
        panel,
    };
    let body = drive(st);
    hyper::Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(
            "content-range",
            format!("bytes {}-{}/*", base, base + len - 1),
        )
        .header(http::header::CONTENT_LENGTH, len)
        .header(http::header::ACCEPT_RANGES, "bytes")
        .body(body)
        .ok()
}
