//! 镜像链+直连腿 ECT 竞速：切块/慢段重分配/补发挑最快，全败则链序串发；图片链 TTFB 校准；剥身份头。
use super::merge::{self, MergeBody};
use super::direct_split::Tpl;
use super::super::path_of;
use super::super::quiet;
use crate::pool;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream;
use crate::util::{now_ms, LogFn};
use bytes::Bytes;
use http::Method;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MIRROR_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// 直连响应头预算按跳记（每跳 2s，不罩整段）。
const DIRECT_HOP_HEAD: Duration = Duration::from_secs(2);
/// 直连整段预算 ≤2 跳×每跳 2s；无镜像兜底时不设预算。
const DIRECT_SEG_TOTAL: Duration = Duration::from_secs(4);
const MIRROR_CHAIN_CAP: usize = 5;
/// 硬错误降权窗；全体都在窗内则放开过滤。
const MIRROR_FAIL_WINDOW_MS: u64 = 45_000;
/// 超时类失败降权窗。
const TIMEOUT_FAIL_WINDOW_MS: u64 = 15_000;
/// 开放区间/无 Range 的体积假设，仅影响派发权重。
const ASSUMED_REQUEST_BYTES: u64 = 8 * 1024 * 1024;

/// 每面镜像的记账：在途字节/流数、单流稳态速度、失败降权窗、建连首包 ttfb、爬坡 EMA。
#[derive(Default)]
pub(in crate::server::mitm) struct MirrorLoad {
    pub(in crate::server::mitm) in_flight_bytes: AtomicU64,
    pub(in crate::server::mitm) in_flight_streams: AtomicU64,
    /// 单流稳态速度 B/s EMA(α=1/4)，取切片段 350-500ms 窗；ECT 分母=速度×在途流数，0=无历史垫底。
    pub(in crate::server::mitm) steady_rate_bps: AtomicU64,
    /// 失败降权到期时刻(纪元 ms)，0=健康；超时短窗、硬错长窗。
    pub(in crate::server::mitm) fail_until: AtomicU64,
    /// 请求→响应头毫秒 EMA(α=1/4)，镜像腿建连+首包估计；直连腿不写恒 0。
    pub(in crate::server::mitm) ttfb_ms: AtomicU64,
    /// 爬坡毫秒 EMA(α=1/4)=响应头→首帧；切尾判据与 ECT 派发读它；镜像首切/补发、直连段写，单流不写(0=无先验)。
    pub(in crate::server::mitm) ramp_ms: AtomicU64,
}

static MIRROR_LOAD: LazyLock<Mutex<HashMap<String, Arc<MirrorLoad>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 硬错误降权 45s；超时类(拨号/首包/起流超时)降权 15s。
fn mark_fail(load: &MirrorLoad, timeout_only: bool) {
    let win = if timeout_only {
        TIMEOUT_FAIL_WINDOW_MS
    } else {
        MIRROR_FAIL_WINDOW_MS
    };
    // 取更晚的截止：避免短窗覆盖长窗。
    load.fail_until
        .fetch_max(now_ms().saturating_add(win), Ordering::Relaxed);
}

fn fail_window_active(load: &MirrorLoad, now: u64) -> bool {
    let until = load.fail_until.load(Ordering::Relaxed);
    until != 0 && now < until
}

/// 超时类识别：超时/timeout/TimedOut/timed out；`kind: TimedOut` 为 io::Error 调试形态，免解析 OS 码。
fn is_timeout_err(e: &str) -> bool {
    e.contains("超时")
        || e.contains("timeout")
        || e.contains("TimedOut")
        || e.to_lowercase().contains("timed out")
}

/// 供直连腿(mod.rs)记账：与镜像共用同一张负载表。
pub(in crate::server::mitm) fn mirror_load(mirror: &str) -> Arc<MirrorLoad> {
    let mut g = MIRROR_LOAD.lock().unwrap_or_else(|p| p.into_inner());
    g.entry(mirror.to_string())
        .or_insert_with(|| Arc::new(MirrorLoad::default()))
        .clone()
}

/// 直连候选的记账键(mod.rs 组装直连腿前后共用)。
pub(in crate::server::mitm) fn direct_load_key(chain_host: &str) -> String {
    format!("direct/{chain_host}")
}

/// 镜像腿"请求→响应头"毫秒入账（EMA α=1/4，首次直入）；只镜像腿写，直连键恒 0。
pub(in crate::server::mitm) fn note_ttfb(mirror: &str, ms: u64) {
    let ld = mirror_load(mirror);
    let old = ld.ttfb_ms.load(Ordering::Relaxed);
    let ema = if old == 0 { ms } else { old * 3 / 4 + ms / 4 };
    ld.ttfb_ms.store(ema, Ordering::Relaxed);
}

/// 爬坡毫秒入账（EMA α=1/4，响应头→首帧），LoadGuard 首帧时调；切尾判据与 ECT 派发读它。
pub(in crate::server::mitm) fn note_ramp(load: &MirrorLoad, ms: u64) {
    let old = load.ramp_ms.load(Ordering::Relaxed);
    let ema = if old == 0 { ms } else { old * 3 / 4 + ms / 4 };
    load.ramp_ms.store(ema, Ordering::Relaxed);
}

/// 段级稳态速度入账（EMA α=1/4），MergeBody 于 500ms 窗/提前收尾时交；0(空窗)不写。
pub(in crate::server::mitm) fn note_steady(mirror: &str, bps: f64) {
    if !bps.is_finite() || bps <= 0.0 {
        return;
    }
    let ld = mirror_load(mirror);
    let sample = bps as u64;
    let old = ld.steady_rate_bps.load(Ordering::Relaxed);
    let ema = if old == 0 { sample } else { old * 3 / 4 + sample / 4 };
    ld.steady_rate_bps.store(ema, Ordering::Relaxed);
}

/// 记账守卫：派发记在途、逐帧归还、Drop 清残余；归还封顶于记账额，采样走原始字节。
pub(in crate::server::mitm) struct LoadGuard {
    load: Arc<MirrorLoad>,
    /// 大文件标记：false=小文件流，与速度/在途/失败窗无关。
    big: bool,
    charged: u64,
    delivered: u64,
    raw_delivered: u64,
    /// 体流起点(响应头到达)：建连打点与段速率分母的起算点。
    head_at: Instant,
    /// 切片段传输起点（收到 206 的时刻，不含建连）：段结束时据此打实测吞吐。
    seg_start: Option<Instant>,
    /// 首包时刻：用于区分握手慢/传输慢。
    seg_first: Option<Instant>,
}

impl LoadGuard {
    /// big=false=小文件流：零充值/归还/采样，与大文件机器解耦。
    pub(in crate::server::mitm) fn charge(load: Arc<MirrorLoad>, new_bytes: u64, big: bool) -> Self {
        let charged = if big { new_bytes } else { 0 };
        if big {
            load.in_flight_bytes.fetch_add(charged, Ordering::Relaxed);
            load.in_flight_streams.fetch_add(1, Ordering::Relaxed);
        }
        LoadGuard {
            load,
            big,
            charged,
            delivered: 0,
            raw_delivered: 0,
            head_at: Instant::now(),
            seg_start: None,
            seg_first: None,
        }
    }

    /// 切片段：记下传输起点(响应头到达)，段结束据此打吞吐。
    pub(in crate::server::mitm) fn segment_from(mut self, t: Instant) -> Self {
        self.seg_start = Some(t);
        self
    }

    /// 交付一帧：按记账额归还(封顶)、原始字节累计；速度走 MergeBody 600ms 稳态窗。
    pub(in crate::server::mitm) fn on_frame(&mut self, n: u64) {
        if n > 0 && self.seg_first.is_none() {
            let at = Instant::now();
            self.seg_first = Some(at);
            // 首帧记爬坡：仅 seg_start 有值时(切片段/补发/直连段)。
            if let Some(start) = self.seg_start {
                note_ramp(&self.load, at.saturating_duration_since(start).as_millis() as u64);
            }
        }
        let credit = n.min(self.charged.saturating_sub(self.delivered));
        self.delivered += credit;
        self.raw_delivered += n;
        if credit > 0 {
            self.load
                .in_flight_bytes
                .fetch_sub(credit, Ordering::Relaxed);
        }
    }

    /// 响应头到达时重置测速时钟：建连等待不进速度样本。
    pub(in crate::server::mitm) fn restart_mark(&mut self) {
        self.head_at = Instant::now();
    }
}

impl Drop for LoadGuard {
    fn drop(&mut self) {
        if !self.big {
            return; // 小文件流零充值/归还。
        }
        let residual = self.charged.saturating_sub(self.delivered);
        if residual > 0 {
            self.load
                .in_flight_bytes
                .fetch_sub(residual, Ordering::Relaxed);
        }
        // 流数随流终结归位；稳态速度沿用旧值，不随流闲重置。
        self.load.in_flight_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

/// ECT 派发：score=(在途+新增)÷(稳态速度×在途流数)+本家爬坡毫秒，最小者胜无容差；分母=N×单流速度估计；ttfb 只进探针排序。
fn pick_mirror(chain: &[String], new_bytes: u64) -> usize {
    let now = now_ms();
    let loads: Vec<Arc<MirrorLoad>> = chain.iter().map(|m| mirror_load(m)).collect();
    let ect_of = |ld: &MirrorLoad| -> u64 {
        let rate = ld.steady_rate_bps.load(Ordering::Relaxed);
        let ramp = ld.ramp_ms.load(Ordering::Relaxed);
        if rate == 0 {
            // 零历史：+∞ 垫底，档内按在途字节排序(闲者先试)，爬坡照样加。
            return u64::MAX / 2 + ld.in_flight_bytes.load(Ordering::Relaxed) + ramp;
        }
        let streams = ld.in_flight_streams.load(Ordering::Relaxed).max(1);
        let capacity = rate.saturating_mul(streams); // B/s，镜像并行吞吐估计
        ld.in_flight_bytes
            .load(Ordering::Relaxed)
            .saturating_add(new_bytes)
            .saturating_mul(1000) // 秒 → 毫秒
            / capacity.max(1)
            + ramp
    };

    let healthy = |ld: &MirrorLoad, allow_recent_failures: bool| -> bool {
        allow_recent_failures || !fail_window_active(ld, now)
    };
    for allow_recent_failures in [false, true] {
        let elig: Vec<usize> = (0..loads.len())
            .filter(|&i| healthy(&loads[i], allow_recent_failures))
            .collect();
        if elig.is_empty() {
            continue;
        }
        // 绝对最小; 完全相等才二级判据。
        let best = elig
            .iter()
            .map(|&i| ect_of(&loads[i]))
            .min()
            .unwrap_or(u64::MAX);
        let tied: Vec<usize> = elig
            .into_iter()
            .filter(|&i| ect_of(&loads[i]) == best)
            .collect();
        if tied.len() == 1 {
            return tied[0];
        }
        // 完全相等: 在途流数最少者胜; 流数也相同才轮转均摊。
        let min_streams = tied
            .iter()
            .map(|&i| loads[i].in_flight_streams.load(Ordering::Relaxed))
            .min()
            .unwrap_or(0);
        let fewest: Vec<usize> = tied
            .into_iter()
            .filter(|&i| loads[i].in_flight_streams.load(Ordering::Relaxed) == min_streams)
            .collect();
        if fewest.len() == 1 {
            return fewest[0];
        }
        let n = TIE_ROTATOR.fetch_add(1, Ordering::Relaxed);
        return fewest[(n % fewest.len() as u64) as usize];
    }
    0
}

/// 轮转计数器：并列候选间均摊。
static TIE_ROTATOR: AtomicU64 = AtomicU64::new(0);

fn walk_order(chain_len: usize, start: usize, limit: usize) -> Vec<usize> {
    if chain_len == 0 {
        return Vec::new();
    }
    (0..chain_len)
        .map(|i| (start + i) % chain_len)
        .take(limit)
        .collect()
}
/// cap 窗口没轮到直连时追加为最后一棒；已在列表或失败窗内不追加。
fn append_direct_if_missed(
    order: &mut Vec<usize>,
    direct_idx: usize,
    fail_until: u64,
    now_ms: u64,
) {
    if order.contains(&direct_idx) {
        return;
    }
    if fail_until != 0 && now_ms < fail_until {
        return;
    }
    order.push(direct_idx);
}

/// bytes=a-b → b-a+1；开放区间/无头/畸形按假设值。派发记账与直连腿共用。
pub(in crate::server::mitm) fn range_bytes(range: Option<&str>) -> u64 {
    let Some(spec) = range.and_then(|r| r.trim().strip_prefix("bytes=")) else {
        return ASSUMED_REQUEST_BYTES;
    };
    let first = spec.split(',').next().unwrap_or("").trim();
    match first.split_once('-') {
        Some((a, b)) => match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            (Ok(lo), Ok(hi)) if hi >= lo => hi - lo + 1,
            _ => ASSUMED_REQUEST_BYTES,
        },
        None => ASSUMED_REQUEST_BYTES,
    }
}

/// 非 3xx、非 HTML；带 Range 必须 206，304 放行；`allow_full` 仅总长探测放行 200 全量。
fn validate_mirror_response(
    had_range: bool,
    status: u16,
    content_type: &str,
    allow_full: bool,
) -> Result<(), String> {
    if status == 304 {
        return Ok(());
    }
    let ct = content_type.to_lowercase();
    if had_range && status != 206 && !(allow_full && status == 200) {
        return Err(format!("状态 {status}(请求带 Range, 未回 206)"));
    }
    if status >= 300 || ct.contains("text/html") {
        return Err(format!("状态 {status}"));
    }
    Ok(())
}

/// 单流 206 必须对得上请求刀口：错位或未带 Range 却回 206 视为该家失败。
fn stream_start_mismatch(req_range: Option<&str>, resp: &hyper::Response<BoxBody>) -> Option<String> {
    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
        return None; // 200/304 等照旧走各自校验
    }
    // 整包 GET 回 206 按该家失败处理（静默截断）。
    let Some(range) = req_range else {
        return Some("未请求 Range 却回 206".to_string());
    };
    let want = merge::parse_range(Some(range)).map(|(a, _)| a)?;
    let cr = resp.headers().get("content-range").and_then(|v| v.to_str().ok());
    merge::check_segment_start(cr, want).err()
}

// ---- 段日志：只记账打吞吐，慢段由合并层重分配 ----

/// 段收尾一行：字节/毫秒/MB/s。
fn log_seg_line(guard: &mut LoadGuard, label: &str, mirror: &str, log: &LogFn, note: &str) {
    let Some(t0) = guard.seg_start.take() else {
        return;
    };
    // 建连耗时 = 打点时刻 − charge 时刻。
    let dial = t0.saturating_duration_since(guard.head_at).as_millis();
    let ms = t0.elapsed().as_millis().max(1);
    let mb = guard.raw_delivered as f64 / 1_048_576.0;
    // 首包 = 响应头→首块数据；无则 0。
    let first = guard
        .seg_first
        .map(|t| t.saturating_duration_since(t0).as_millis())
        .unwrap_or(0);
    (log)(&format!(
        "[段] {label} {mirror} {mb:.1}MB / {ms}ms = {:.2}MB/s (建连 {dial}ms, 首包 {first}ms){note}",
        mb * 1000.0 / ms as f64
    ));
}

/// 切片段只记账打吞吐，不判掐：慢段由合并层重分配。
fn account_seg(
    body: BoxBody,
    guard: LoadGuard,
    label: String,
    mirror: String,
    log: LogFn,
) -> BoxBody {
    let st = (body, guard, label, mirror, log);
    let stream = futures_util::stream::unfold(st, |mut st| async move {
        match http_body_util::BodyExt::frame(&mut st.0).await {
            Some(Ok(frame)) => {
                let n = frame.data_ref().map(|d| d.len() as u64).unwrap_or(0);
                st.1.on_frame(n);
                Some((Ok(frame), st))
            }
            Some(Err(e)) => {
                log_seg_line(&mut st.1, &st.2, &st.3, &st.4, " (上游断流)");
                Some((Err(e), st))
            }
            None => {
                log_seg_line(&mut st.1, &st.2, &st.3, &st.4, "");
                None
            }
        }
    });
    BoxBody::new(http_body_util::StreamBody::new(stream))
}

/// 小文件链限前 5 家，大文件全链。
fn mirror_chain_cap(host: &str) -> Option<usize> {
    (!pool::route::is_big_file_host(host)).then_some(MIRROR_CHAIN_CAP)
}

/// 直连腿注入接口：拨号/记账由 mod.rs 组装，这里只管 ECT 派发与失败降权。
pub(in crate::server::mitm) type DirectLeg<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<hyper::Response<BoxBody>, String>> + Send + 'a>,
>;

pub(in crate::server::mitm) async fn chain_fetch(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    direct: DirectLeg<'_>,
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<hyper::Response<BoxBody>, String> {
    let orig_url = format!(
        "https://{host}{}",
        out.uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_default()
    );
    let path = path_of(out.uri());
    // release 附件走专属链；URL 仍用原 host。
    let chain_host = pool::route::mirror_chain_host(host, &path);
    if chain_host != host && quiet::first_time("chain", host) {
        (log)(&format!(
            "[镜像] {host}{path} 归属链 {chain_host}（不用 {host} 自己的链）"
        ));
    }
    let range = out.headers().get("range").and_then(|v| v.to_str().ok());
    let cond = out
        .headers()
        .get("if-none-match")
        .or_else(|| out.headers().get("if-modified-since"))
        .and_then(|v| v.to_str().ok());
    if let Some(r) = range.filter(|_| quiet::first_time("range", host)) {
        (log)(&format!("[镜像] {host}{path} 客户端 Range: {r}"));
    }
    if let Some(c) = cond {
        (log)(&format!("[镜像] {host}{path} 客户端条件请求: {c}"));
    }
    // 下载全走镜像(含带 token/签名 URL)；镜像请求不携带身份头。
    let chain = pool::mirror_chain(&chain_host);
    // 直连以 direct/{host} 参与 ECT；502 仅在镜像与直连全灭时。
        let direct_key = direct_load_key(&chain_host);
    let mut candidates: Vec<String> = chain.clone();
    candidates.push(direct_key.clone());
    // 熔断只拦有镜像候选的请求：零镜像时直连独走。
    if !chain.is_empty() && pool::MIRROR_BREAKER.open(&chain_host) {
        return Err(format!("{host} 镜像链熔断中(60s 内快速失败)"));
    }
    let limit = mirror_chain_cap(&chain_host)
        .unwrap_or(candidates.len())
        .min(candidates.len());
    let new_bytes = range_bytes(out.headers().get("range").and_then(|v| v.to_str().ok()));
    // 单字节探片不切分/不记账；大文件域直连第一棒，镜像兜底。
    let big = pool::route::is_big_file_host(&chain_host) && !merge::is_probe_range(range);
    // 有富余镜像才切片并发；探片/开区间/不支持 Range/无空闲则回单流。
    if big {
        match split_download(log, out, &orig_url, host, &candidates, info, replay).await {
            Ok(Some(resp)) => return Ok(resp),
            Ok(None) => {}
            Err(e) => (log)(&format!("[切片] {host}{path} 放弃切片({e}), 回单流")),
        }
    }
    // 探片直连先行：起轮点换到直连腿(候选末位)，镜像随后兜底；单流路由读同一张 5ms 账(含本家爬坡)。
    let probe = merge::is_probe_range(range) && pool::route::is_big_file_host(&chain_host);
    let start = if big {
        pick_mirror(&candidates, new_bytes)
    } else if probe {
        candidates.len() - 1
    } else {
        0
    };
    let mut direct = direct;
    let mut order = walk_order(candidates.len(), start, limit);
    append_direct_if_missed(
        &mut order,
        candidates.len() - 1,
        if big {
            mirror_load(&direct_key).fail_until.load(Ordering::Relaxed)
        } else {
            0
        },
        now_ms(),
    );
    for i in order {
        let m = candidates[i].as_str();
        // 直连候选：拨号/游标/连接池/记账包装在 fetch future 内(mod.rs 组装)。
        if m == direct_key {
            let t0 = Instant::now();
            match direct.as_mut().await {
                Ok(mut resp) => {
                    resp.extensions_mut().insert("direct");
                    if big {
                        mirror_load(&direct_key)
                            .fail_until
                            .store(0, Ordering::Relaxed);
                    }
                    (log)(&format!(
                        "[直连] {host}{path} {}({}ms), 候选 {}/{}",
                        if big {
                            "ECT 胜出"
                        } else if probe {
                            "探片直连"
                        } else {
                            "链序首位"
                        },
                        t0.elapsed().as_millis(),
                        i + 1,
                        candidates.len()
                    ));
                    pool::MIRROR_BREAKER.clear(&chain_host);
                    return Ok(resp);
                }
                Err(e) => {
                    if big {
                        // 超时与硬错误分开降权。
                        mark_fail(&mirror_load(&direct_key), is_timeout_err(&e));
                    }
                    (log)(&format!(
                        "[直连] {host}{path} 失败({e}, {}ms), 链内下一个",
                        t0.elapsed().as_millis()
                    ));
                    continue;
                }
            }
        }
        let req = match mirror_request(out, m, &orig_url) {
            Ok(r) => r,
            Err(e) => {
                (log)(&format!("[镜像] {host} {m} 请求构造失败({e}), 链内下一个"));
                continue;
            }
        };
        let mut guard = LoadGuard::charge(mirror_load(m), new_bytes, big);
        let t0 = Instant::now();
        // 请求的 Range 先抽出（mirror_do 会拿走 req）供 206 刀口校验。
        let req_range = req
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match mirror_do(req, m, log).await {
            Ok(resp) => {
                // 单流 206 刀口校验：错位回包按该家失败处理。
                if let Some(e) = stream_start_mismatch(req_range.as_deref(), &resp) {
                    if big {
                        mark_fail(&mirror_load(m), false);
                    }
                    (log)(&format!(
                        "[镜像] {host}{path} {m} 刀口不符({e}), 链内下一个"
                    ));
                    continue;
                }
                // 头已到：重跑码表；建连/等待耗时不进速度样本。
                guard.restart_mark();
                if big {
                    mirror_load(m).fail_until.store(0, Ordering::Relaxed);
                }
                // 仅首次用这家/换链/头过慢(>800ms)时记日志。
                let first = quiet::first_time("mirror", m);
                let rotated = quiet::mirror_rotated(&chain_host, m);
                let ms = t0.elapsed().as_millis();
                if first || rotated || ms > 800 {
                    (log)(&format!(
                        "[镜像] {host}{path} via {m} (链位 {}/{len}, {} #{}, 头 {ms}ms)",
                        i + 1,
                        if big { "ECT起点" } else { "链序起点" },
                        start + 1,
                        len = chain.len(),
                    ));
                }
                pool::MIRROR_BREAKER.clear(&chain_host);
                let (mut parts, body) = resp.into_parts();
                parts.extensions.insert("mirror");
                let body = if big {
                    account_seg(
                        body,
                        guard,
                        format!("{host}{path}"),
                        m.to_string(),
                        log.clone(),
                    )
                } else {
                    let body = http_body_util::BodyExt::map_frame(body, move |frame| {
                        if let Some(n) = frame.data_ref().map(|d| d.len() as u64) {
                            guard.on_frame(n);
                        }
                        frame
                    });
                    BoxBody::new(body)
                };
                return Ok(hyper::Response::from_parts(parts, body));
            }
            Err(e) => {
                if big {
                    mark_fail(&mirror_load(m), is_timeout_err(&e));
                }
                (log)(&format!(
                    "[镜像] {host} {m} 失败({e}, {}ms), 链内下一个",
                    t0.elapsed().as_millis()
                ));
            }
        }
    }
    // 纯直连耗尽(零镜像)不给链上熔断。
    if !chain.is_empty() {
        pool::MIRROR_BREAKER.set(&chain_host);
    }
    Err(format!("{host} 镜像链全灭({chain_host} 候选 {limit} 个)"))
}
/// 总长记忆：206 Content-Range 权威总长存 10 分钟，供同 URL 无 Range 请求复用。
static TOTAL_MEMO: LazyLock<Mutex<HashMap<String, (u64, Instant)>>> =
    LazyLock::new(Default::default);

fn total_memo_get(key: &str) -> Option<u64> {
    let mut g = TOTAL_MEMO.lock().unwrap();
    if g.len() >= 256 {
        g.retain(|_, (_, at)| at.elapsed() < UNSLICEABLE_TTL);
    }
    g.get(key)
        .filter(|(_, at)| at.elapsed() < UNSLICEABLE_TTL)
        .map(|(t, _)| *t)
}

fn total_memo_put(key: &str, total: u64) {
    let mut g = TOTAL_MEMO.lock().unwrap();
    g.insert(key.to_string(), (total, Instant::now()));
}

/// 记忆与段响应自报总长不符时作废（错值躺满 600s 会切短整窗下载）。
fn total_memo_remove(key: &str) {
    TOTAL_MEMO.lock().unwrap().remove(key);
}

/// 无 Range 时发 1 字节 Range 探测总长；头两家各试一次，谁先给用谁。
enum Probe {
    /// 206 + Content-Range：拿到总长，可切。
    Total(u64),
    /// 忽略 Range 回 200 全量：body 即整份文件，当单流交出。
    NotSliceable(hyper::Response<BoxBody>),
}

// 参数均为同链路借用，拆结构体收益不抵改动面。
#[allow(clippy::too_many_arguments)]
async fn probe_total(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    cands: &[&str],
    orig_url: &str,
    host: &str,
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
    tpl: &Tpl,
) -> Result<Probe, String> {
    let mut last = "无健康候选".to_string();
    for m in cands {
        match probe_total_one(log, out, m, orig_url, host, info, replay, tpl).await {
            Ok(p) => return Ok(p),
            Err(e) => {
                (log)(&format!("[切片] {host} 探测总长 {m} 失败({e}), 换下一家"));
                last = e;
            }
        }
    }
    Err(last)
}

#[allow(clippy::too_many_arguments)]
async fn probe_total_one(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    mirror: &str,
    orig_url: &str,
    host: &str,
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
    tpl: &Tpl,
) -> Result<Probe, String> {
    let tag = if mirror.starts_with("direct/") {
        "direct"
    } else {
        "mirror"
    };
    let mut resp = if mirror.starts_with("direct/") {
        segment_direct(
            log,
            tpl,
            host,
            info,
            replay,
            Some(http::HeaderValue::from_static("bytes=0-0")),
            None,
        )
        .await?
    } else {
        let mut req = mirror_request(out, mirror, orig_url)?;
        req.headers_mut().insert(
            http::header::RANGE,
            http::HeaderValue::from_static("bytes=0-0"),
        );
        // 探测专用：允许回 200 全量，整份 body 当单流交出。
        mirror_do_inner(req, mirror, log, true).await?
    };
    if let Some(t) = merge::content_range_total(
        resp.headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
    ) {
        return Ok(Probe::Total(t));
    }
    if resp.status() == http::StatusCode::OK {
        resp.extensions_mut().insert(tag);
        return Ok(Probe::NotSliceable(resp));
    }
    Err(format!(
        "{mirror} 未给 Content-Range 总长(回 {})",
        resp.status()
    ))
}

/// 不可切片标记：host+path → 时刻，10 分钟内同一 URL 不再探测。
const UNSLICEABLE_TTL: Duration = Duration::from_secs(600);
static UNSLICEABLE: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);

fn marked_unsliceable(key: &str) -> bool {
    UNSLICEABLE
        .lock()
        .unwrap()
        .get(key)
        .is_some_and(|t| t.elapsed() < UNSLICEABLE_TTL)
}

fn mark_unsliceable(key: String) {
    let mut g = UNSLICEABLE.lock().unwrap();
    if g.len() >= 256 {
        g.retain(|_, t| t.elapsed() < UNSLICEABLE_TTL);
    }
    g.insert(key, Instant::now());
}

/// 直连段请求：克隆模板头换本段 Range；302 跟一跳带 Range；预算按跳记(每跳 2s)。
async fn segment_direct(
    log: &LogFn,
    tpl: &Tpl,
    host: &str,
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
    range: Option<http::HeaderValue>,
    hop_budget: Option<Duration>,
) -> Result<hyper::Response<BoxBody>, String> {
    let mut req = hyper::Request::builder()
        .method(tpl.method.clone())
        .uri(tpl.uri.clone())
        .body(protocol::empty_body())
        .map_err(|err| err.to_string())?;
    *req.headers_mut() = tpl.headers.clone();
    if let Some(range) = &range {
        req.headers_mut().insert(http::header::RANGE, range.clone());
    }
    strip_body_headers(&mut req);
    let mut resp = match hop_budget {
        Some(b) => tokio::time::timeout(b, super::super::get_direct(log, &req, host, info, replay))
            .await
            .map_err(|_| format!("直连首包超时({}ms)", b.as_millis()))??,
        None => super::super::get_direct(log, &req, host, info, replay).await?,
    };

    // 3xx 最多跟两跳，每跳各付各的预算。
    let mut hops = 0;
    while resp.status().is_redirection() && hops < 2 {
        let Some(loc) = resp
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
        else {
            break;
        };
        let Ok(uri) = loc.parse::<http::Uri>() else {
            break;
        };
        let Some(next_host) = uri.host().map(str::to_string) else {
            break;
        };
        hops += 1;
        (log)(&format!("[切片] 直连 {host} 跳转到 {next_host}"));
        let mut req2 = hyper::Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .body(protocol::empty_body())
            .map_err(|err| err.to_string())?;
        for (k, v) in req.headers() {
            if k.as_str().eq_ignore_ascii_case("host") {
                continue;
            }
            req2.headers_mut().insert(k.clone(), v.clone());
        }
        if let Some(range) = &range {
            req2.headers_mut()
                .insert(http::header::RANGE, range.clone());
        }
        let fresh = super::super::UpstreamInfo::default();
        resp = match hop_budget {
            Some(b) => tokio::time::timeout(
                b,
                super::super::get_direct(log, &req2, &next_host, &fresh, replay),
            )
            .await
            .map_err(|_| format!("直连跳转首包超时({}ms)", b.as_millis()))??,
            None => super::super::get_direct(log, &req2, &next_host, &fresh, replay).await?,
        };
        (log)(&format!("[切片] 直连 {next_host} 回 {}", resp.status()));
    }
    Ok(resp)
}

/// 分段请求统一剥压缩/条件头：避免坏数据与 304。
fn strip_body_headers(req: &mut hyper::Request<BoxBody>) {
    for h in [
        http::header::ACCEPT_ENCODING,
        http::header::IF_NONE_MATCH,
        http::header::IF_MODIFIED_SINCE,
        http::header::IF_RANGE,
    ] {
        req.headers_mut().remove(h);
    }
}

/// Range end 为闭区间末端：主切片传 e-1，补发传 e。
fn segment_range(s: u64, end: u64) -> Result<http::HeaderValue, String> {
    http::HeaderValue::from_str(&format!("bytes={s}-{end}")).map_err(|err| err.to_string())
}

/// 无 Range 首块占比（千分比）：15% 整块握持，测速落定后交派发器起流；
/// 其余 85% 按镜像+直连家数拆片立即并发，边下边出速度样本。带 Range 不设首块。
const NATIVE_HEAD_PERMILLE: u64 = 150;

/// 切片计划：(首块字节数, 立即发的片数)。
/// 无 Range → 15% 首块握持 + 85% 按家数每家一片；带 Range → 无首块，按家数每家一片。
fn split_plan(no_range: bool, candidates: usize, len: u64) -> (u64, usize) {
    if no_range {
        (len * NATIVE_HEAD_PERMILLE / 1000, candidates.max(1))
    } else {
        (0, candidates)
    }
}

/// 首轮建连闸门：按 mirror 每家一把 Semaphore(1)、进程级共享；首片拿到响应头才放行下一片复用同一条 h2，跨家仍全并发。
static MIRROR_GATES: LazyLock<Mutex<HashMap<String, Arc<Semaphore>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn mirror_gates<'a>(idle: &[&'a str]) -> HashMap<&'a str, Arc<Semaphore>> {
    let mut global = MIRROR_GATES
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let mut out: HashMap<&'a str, Arc<Semaphore>> = HashMap::new();
    for &m in idle {
        // 直连腿走自管 h2，不在 mirror_client 池里，无需闸门。
        if m.starts_with("direct/") {
            continue;
        }
        let gate = global
            .entry(m.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(1)))
            .clone();
        out.insert(m, gate);
    }
    out
}

/// 切片下载：校准(有未测镜像且候选全闲)或无 Range → 每镜像一片；带 Range 单流 ECT 最优。
async fn split_download(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    host: &str,
    candidates: &[String],
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<Option<hyper::Response<BoxBody>>, String> {
    if out.method() != http::Method::GET {
        return Ok(None); // HEAD/其他方法没有体可切
    }
    let path = out.uri().path().to_string();
    // 不可切片 URL 10 分钟内不再探测；键带 query 防不同签名对象串记忆。
    let slice_key = match out.uri().query() {
        Some(q) => format!("{host}{path}?{q}"),
        None => format!("{host}{path}"),
    };
    if marked_unsliceable(&slice_key) {
        return Ok(None);
    }
    let now = now_ms();
    let healthy: Vec<&str> = candidates
        .iter()
        .filter(|m| !fail_window_active(&mirror_load(m), now))
        .map(|m| m.as_str())
        .collect();
    let range = out.headers().get("range").and_then(|v| v.to_str().ok());
    // 切片门：校准(有未测镜像且候选全闲)或无 Range → 每镜像一片；带 Range → 单流 ECT。
    let unmeasured = healthy
        .iter()
        .any(|m| mirror_load(m).steady_rate_bps.load(Ordering::Relaxed) == 0);
    let all_idle = healthy
        .iter()
        .all(|m| mirror_load(m).in_flight_bytes.load(Ordering::Relaxed) == 0);
    if !((unmeasured && all_idle) || range.is_none()) {
        return Ok(None);
    }
    let idle: Vec<&str> = healthy.clone();
    // 直连段模板：与直连切片共用 Tpl(direct_split.rs)，补发起流跑在旁路任务。
    let tpl = Tpl::of(out);
    let (base, len, known_total) = match range {
        // 开区间/多区间/畸形不切。
        Some(_) => match merge::parse_range(range) {
            Some((a, Some(b))) if b >= a => (a, b - a + 1, None),
            _ => return Ok(None),
        },
        None => match total_memo_get(&slice_key) {
            // 总长记忆命中：省掉探测往返（结果只记 10 分钟）。
            Some(t) => (0, t, Some(t)),
            None => {
                // 探测串发：直连先试，再按镜像链序逐家；首个给出 Content-Range 总长者胜。
                let mut probe_cands: Vec<&str> = Vec::new();
                if let Some(&d) = healthy.iter().find(|m| m.starts_with("direct/")) {
                    probe_cands.push(d);
                }
                probe_cands.extend(healthy.iter().filter(|m| !m.starts_with("direct/")).copied());
                match probe_total(log, out, &probe_cands, orig_url, host, info, replay, &tpl).await
                {
                    Ok(Probe::Total(t)) if t > 0 => {
                        total_memo_put(&slice_key, t);
                        (0, t, Some(t))
                    }
                    Ok(Probe::Total(_)) => return Ok(None),
                    // 回 200 全量：探测 body 即整份文件，按单流交出。
                    Ok(Probe::NotSliceable(resp)) => {
                        mark_unsliceable(slice_key.clone());
                        return Ok(Some(resp));
                    }
                    Err(e) => {
                        (log)(&format!("[切片] {host}{path} 探测总长失败({e}), 回单流"));
                        return Ok(None);
                    }
                }
            }
        },
    };
    // 无 Range：头 15% 整块握持，尾 85% 按家数每家一片并发测速；带 Range 全长按家数每家一片。
    let (head_len, want) = split_plan(range.is_none(), idle.len(), len);
    let segs = merge::split_even(base + head_len, len - head_len, want);
    if segs.len() < 2 {
        return Ok(None);
    }
    (log)(&format!(
        "[切片] {host}{path} 头块 {}KB 握持, 尾 {} 段(每家一片)并发测速",
        head_len / 1024,
        segs.len()
    ));
    // 有镜像兜底才给直连设按跳预算；零镜像时不设预算。
    let has_mirror = healthy.iter().any(|m| !m.starts_with("direct/"));
    // 同家多片串行建连、跨家全并发(mirror_gates)：首片拿到响应头即放行下一片搭同一条连接。
    let gates = mirror_gates(&idle);
    let futs = segs.iter().enumerate().map(|(i, &(s, e))| {
        let m = idle[i % idle.len()];
        let gate = gates.get(m).cloned();
        let host = host.to_string();
        let tpl = tpl.clone();
        async move {
            let is_direct = m.starts_with("direct/");
            // 直连走 fetch_segment_direct，镜像 charge 后打请求；两腿统一回 (guard, resp)。
            let got: Result<(LoadGuard, hyper::Response<BoxBody>), String> = if is_direct {
                // 直连分段预算按跳记(每跳 2s)、整段 ≤2 跳。
                fetch_segment_direct(log, &tpl, &host, info, replay, m, s, e, has_mirror).await
            } else {
                // 同家串行闸：持有到响应头到手即释放，下一片复用这条 h2 开新 stream。
                let _gate_permit = match &gate {
                    Some(g) => Some(g.acquire().await.expect("mirror gate 未关闭")),
                    None => None,
                };
                let guard = LoadGuard::charge(mirror_load(m), e - s, true);
                let resp = match mirror_request(out, m, orig_url) {
                    Ok(mut req) => {
                        let hv = http::HeaderValue::from_str(&format!("bytes={s}-{}", e - 1))
                            .map_err(|err| err.to_string())?;
                        req.headers_mut().insert(http::header::RANGE, hv);
                        strip_body_headers(&mut req);
                        mirror_do(req, m, log).await
                    }
                    Err(err) => Err(err),
                }?;
                Ok((guard, resp))
            };
            match got {
                Ok((guard, resp)) if resp.status() == http::StatusCode::PARTIAL_CONTENT => {
                    merge::check_segment_start(
                    resp.headers()
                        .get("content-range")
                        .and_then(|v| v.to_str().ok()),
                    s,
                )?;
                    let at = Instant::now();
                    Ok((guard.segment_from(at), at, resp))
                }
                Ok((_, resp)) => {
                    // 4xx 带上正文前 200 字节。
                    let status = resp.status();
                    let mut hint = String::new();
                    if status.is_client_error() {
                        let mut body = resp.into_body();
                        let mut got: Vec<u8> = Vec::new();
                        while got.len() < 200 {
                            match http_body_util::BodyExt::frame(&mut body).await {
                                Some(Ok(f)) => {
                                    if let Some(d) = f.data_ref() {
                                        got.extend_from_slice(d);
                                    }
                                }
                                _ => break,
                            }
                        }
                        hint = format!(
                            ": {}",
                            String::from_utf8_lossy(&got).replace(['\r', '\n'], " ")
                        );
                    }
                    Err(format!("{m} 不支持分段(回 {status}{hint})"))
                }
                Err(err) => Err(err),
            }
        }
    });
    let results = futures_util::future::join_all(futs).await;
    // 段响应除逐跳/分段头外统一搬运：content-disposition/etag/last-modified 影响客户端行为。
    let mut extra: Option<Vec<(http::HeaderName, http::HeaderValue)>> = None;
    let mut total = known_total;
    let mut seg_reported_total: Option<u64> = None;
    let mut bodies: Vec<(u64, u64, Instant, BoxBody, String, u64)> =
        Vec::with_capacity(segs.len());
    let mut dead = 0usize;
    let mut failed: Vec<(u64, u64)> = Vec::new();
    for (i, r) in results.into_iter().enumerate() {
        let (s, e) = segs[i];
        let end = e - base;
        match r {
            Ok((guard, at, resp)) => {
                if extra.is_none() {
                    // 跳过清单同 direct_split::skip_response_header。
                    extra = Some(
                        resp.headers()
                            .iter()
                            .filter(|(k, _)| {
                                !super::direct_split::skip_response_header(k.as_str())
                            })
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    );
                    seg_reported_total = merge::content_range_total(
                        resp.headers()
                            .get("content-range")
                            .and_then(|v| v.to_str().ok()),
                    );
                    total = total.or(seg_reported_total);
                }
                let m = idle[i % idle.len()];
                let body = account_seg(
                    resp.into_body(),
                    guard,
                    format!("{host}{path}"),
                    m.to_string(),
                    log.clone(),
                );
                let ramp = mirror_load(m).ramp_ms.load(Ordering::Relaxed);
                bodies.push((s - base, end, at, body, m.to_string(), ramp));
            }
            Err(err) => {
                dead += 1;
                // 镜像候选失败降权：超时 15s/硬错 45s；直连腿在 fetch_segment_direct 内降权。
                let m = idle[i % idle.len()];
                if !m.starts_with("direct/") {
                    mark_fail(&mirror_load(m), is_timeout_err(&err));
                }
                (log)(&format!(
                    "[切片] {host}{path} 段 [{s}..{e}) 失败({err}), 立刻补发"
                ));
                let ramp = mirror_load(m).ramp_ms.load(Ordering::Relaxed);
                bodies.push((
                    s - base,
                    end,
                    Instant::now(),
                    protocol::empty_body(),
                    m.to_string(),
                    ramp,
                ));
                failed.push((s - base, end));
            }
        }
    }
    if dead == segs.len() {
        return Ok(None); // 全灭退回单流。
    }
    // 总长对账不符则作废记忆、回单流（错总长会静默截短文件）。
    if let (Some(known), Some(actual)) = (known_total, seg_reported_total) {
        if known != actual {
            total_memo_remove(&slice_key);
            (log)(&format!(
                "[切片] {host}{path} 总长对账不符(记忆 {known} vs 首段 {actual}), 作废记忆回单流"
            ));
            return Ok(None);
        }
    }
    let total_hdr = total
        .map(|t| t.to_string())
        .unwrap_or_else(|| "*".to_string());
    let mut builder = hyper::Response::builder();
    builder = if range.is_some() {
        builder.status(http::StatusCode::PARTIAL_CONTENT).header(
            http::header::CONTENT_RANGE,
            format!("bytes {}-{}/{total_hdr}", base, base + len - 1),
        )
    } else {
        builder.status(http::StatusCode::OK)
    };
    if let Some(hs) = extra {
        for (k, v) in hs {
            builder = builder.header(k, v);
        }
    }
    builder = builder.header(http::header::CONTENT_LENGTH, len);
    // 起流收口成闭包 Fetch：捕获模板/上游/重放体，补发两腿都走 ECT 挑。
    let chain: Vec<String> = healthy.iter().map(|m| m.to_string()).collect();
    let (orig, host_s, log_s) = (orig_url.to_string(), host.to_string(), log.clone());
    let tpl2 = std::sync::Arc::new(tpl);
    let (info2, replay2) = (info.clone(), replay.clone());
    let fetch: Fetch = Arc::new(move |from: u64, to: u64| {
        let (chain, orig, host_s, log_s, tpl, info, replay) = (
            chain.clone(),
            orig.clone(),
            host_s.clone(),
            log_s.clone(),
            tpl2.clone(),
            info2.clone(),
            replay2.clone(),
        );
        Box::pin(async move {
            split_fetch(
                &chain, &orig, &host_s, base, from, to, &log_s, &tpl, &info, &replay,
            )
            .await
        })
    });
    let ctx = SplitCtx {
        fetch,
        host: host.to_string(),
        log: log.clone(),
    };
    let mut mb = MergeBody::new(bodies, len);
    // 无 Range：头 15% 整块握持，开头留洞；尾块测速落定+切尾后才放行给派发器起流。
    // head_len=0（带 Range）时 hold_head 空操作，行为不变。
    mb.hold_head(0, head_len);
    // 开场失败的段立刻排队补发。
    for (a, b) in failed {
        mb.queue_fill(a, b);
    }
    let body = drive_split(mb, ctx);
    builder.body(body).map(Some).map_err(|e| e.to_string())
}

/// 为 [from,to) 起新流：候选=镜像+健康直连，ECT 挑最小，两边都记账采样。
#[allow(clippy::too_many_arguments)]
async fn split_fetch(
    chain: &[String],
    orig_url: &str,
    host: &str,
    base: u64,
    from: u64,
    to: u64,
    log: &LogFn,
    tpl: &Tpl,
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<FilledSeg, String> {
    // 按 ECT(排空毫秒+爬坡毫秒)挑最小，不挑最空闲。
    let mut cands: Vec<String> = chain
        .iter()
        .filter(|m| !m.starts_with("direct/"))
        .cloned()
        .collect();
    if let Some(d) = chain.iter().find(|m| m.starts_with("direct/")) {
        cands.push(d.clone());
    }
    if cands.is_empty() {
        return Err("无可用补发源".to_string());
    }
    let m = cands[pick_mirror(&cands, to - from)].clone();
    let (s, e) = (base + from, base + to - 1);
    if m.starts_with("direct/") {
        let has_mirror = cands.len() > 1;
        // e 已是闭区间末端(base+to-1)，fetch 收开区间 base+to 不再减 1。
        let got = fetch_segment_direct(log, tpl, host, info, replay, &m, s, base + to, has_mirror)
            .await;
        finish_fill(got, &m, host, s, log).await
    } else {
        let guard = LoadGuard::charge(mirror_load(&m), to - from, true);
        // 补发一律 GET。
        let req = hyper::Request::builder()
            .method(http::Method::GET)
            .uri(mirror_url(m.as_str(), orig_url))
            .header(http::header::USER_AGENT, MIRROR_UA)
            .header(http::header::RANGE, segment_range(s, e)?)
            .body(protocol::empty_body())
            .map_err(|e| e.to_string())?;
        let got = mirror_do(req, &m, log).await.map(|resp| (guard, resp));
        finish_fill(got, &m, host, s, log).await
    }
}

/// 直连段获取(首切/补发共用)：charge→Range→直拨→有镜像设跳预算→失败降权；回 (guard, resp)。
#[allow(clippy::too_many_arguments)]
async fn fetch_segment_direct(
    log: &LogFn,
    tpl: &Tpl,
    host: &str,
    info: &super::super::UpstreamInfo,
    replay: &Option<Bytes>,
    m: &str,
    s: u64,
    e: u64, // 开区间末端；Range 取 [s, e-1]
    has_mirror: bool,
) -> Result<(LoadGuard, hyper::Response<BoxBody>), String> {
    let guard = LoadGuard::charge(mirror_load(m), e - s, true);
    let range = segment_range(s, e - 1)?;
    let attempt = segment_direct(
        log,
        tpl,
        host,
        info,
        replay,
        Some(range),
        has_mirror.then_some(DIRECT_HOP_HEAD),
    );
    let got = if has_mirror {
        match tokio::time::timeout(DIRECT_SEG_TOTAL, attempt).await {
            Ok(r) => r,
            Err(_) => Err("直连整段预算耗尽(含 302 跳)".to_string()),
        }
    } else {
        attempt.await
    };
    if !matches!(got.as_ref(), Ok(r) if r.status() == http::StatusCode::PARTIAL_CONTENT) {
        mark_fail(&mirror_load(m), matches!(got.as_ref(), Err(err) if is_timeout_err(err)));
    }
    got.map(|resp| (guard, resp))
}

/// 补发收尾(两腿共用)：206 校验起点并接上 guard 记账；非 206 报错。
async fn finish_fill(
    got: Result<(LoadGuard, hyper::Response<BoxBody>), String>,
    m: &str,
    host: &str,
    s: u64,
    log: &LogFn,
) -> Result<FilledSeg, String> {
    match got {
        Ok((guard, resp)) if resp.status() == http::StatusCode::PARTIAL_CONTENT => {
            merge::check_segment_start(
                resp.headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok()),
                s,
            )?;
            let at = Instant::now();
            let guard = guard.segment_from(at);
            let ramp = mirror_load(m).ramp_ms.load(Ordering::Relaxed);
            Ok(FilledSeg {
                body: account_seg(
                    resp.into_body(),
                    guard,
                    format!("{host} 补发"),
                    m.to_string(),
                    log.clone(),
                ),
                owner: m.to_string(),
                ramp,
            })
        }
        Ok((_, resp)) => Err(format!(
            "{m} 补发回 {} 而非 206 (host {host})",
            resp.status()
        )),
        Err(err) => Err(err),
    }
}

/// 起流结果：[from,to) 流 + 来源 + 来源爬坡毫秒(喂切尾判据)。
pub(super) struct FilledSeg {
    pub(super) body: BoxBody,
    pub(super) owner: String,
    pub(super) ramp: u64,
}

/// 起流函数签名类型：FetchFuture / Fetch。
pub(super) type FetchFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<FilledSeg, String>> + Send + Sync>>;
pub(super) type Fetch = Arc<dyn Fn(u64, u64) -> FetchFuture + Send + Sync>;

/// 切片调度上下文：缺口/重分配尾巴从这里要新流(两腿共用驱动)。
pub(super) struct SplitCtx {
    pub(super) fetch: Fetch,
    pub(super) host: String,
    pub(super) log: LogFn,
}

/// 体检间隔 500ms（停滞判据 5s）。
const SPLIT_TICK: Duration = Duration::from_millis(500);
/// 起流失败重试间隔 250ms。
const RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// 旁路起流的结果：成功就接上这条流，失败就排队重发。
enum Fetched {
    Ok {
        from: u64,
        to: u64,
        body: BoxBody,
        owner: String,
        ramp: u64,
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
    Fetched(Fetched),
    Frame(Option<Result<hyper::body::Frame<bytes::Bytes>, std::io::Error>>),
    Tick,
}

fn apply_fetched(mb: &mut MergeBody, ctx: &SplitCtx, msg: Fetched) {
    match msg {
        Fetched::Ok {
            from,
            to,
            body,
            owner,
            ramp,
        } => {
            (ctx.log)(&format!(
                "[切片] {} [{from}..{to}) 起新流 ({}KB)",
                ctx.host,
                (to - from) / 1024
            ));
            mb.feed(from, to, Instant::now(), body, owner, ramp);
        }
        Fetched::Err { from, to, err, ms } => {
            (ctx.log)(&format!(
                "[切片] {} [{from}..{to}) 起流失败({err}, {ms}ms)",
                ctx.host
            ));
            mb.retry_fill(from, to);
        }
    }
}

/// 切片驱动：发缺口/收停滞/重分配慢段，其余泵数据；起流走旁路任务不挡泵。
pub(super) fn drive_split(mb: MergeBody, ctx: SplitCtx) -> BoxBody {
    let (tx, rx) = tokio::sync::mpsc::channel::<Fetched>(8);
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
                            merge::MAX_DEAD_FILLS
                        ));
                        return Some((
                            Err(std::io::Error::other("切片补发连续失败")),
                            (mb, ctx, rx, t0, first),
                        ));
                    }
                    // 先收旁路回来的流。
                    while let Ok(msg) = rx.try_recv() {
                        apply_fetched(&mut mb, &ctx, msg);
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
                                match tokio::time::timeout(MIRROR_HEAD_TIMEOUT, fetch(from, to))
                                    .await
                                {
                                    Ok(Ok(FilledSeg { body, owner, ramp })) => Fetched::Ok {
                                        from,
                                        to,
                                        body,
                                        owner,
                                        ramp,
                                    },
                                    Ok(Err(e)) => Fetched::Err {
                                        from,
                                        to,
                                        err: e,
                                        ms: t.elapsed().as_millis(),
                                    },
                                    Err(_) => Fetched::Err {
                                        from,
                                        to,
                                        err: "起流超时".to_string(),
                                        ms: t.elapsed().as_millis(),
                                    },
                                };
                            if matches!(msg, Fetched::Err { .. }) {
                                tokio::time::sleep(RETRY_BACKOFF).await;
                            }
                            let _ = tx.send(msg).await;
                        });
                    }
                    // 段级稳态速度落定(500ms 窗/提前收尾) → 喂镜像级 EMA。
                    for (owner, rate) in mb.take_steady_events() {
                        note_steady(&owner, rate);
                    }
                    // 体检：停滞收尸、速率比例重分配；速度落定立即体检一次。
                    let done_event = mb.take_done_probe();
                    if done_event || mb.tick_due(Instant::now()) {
                        let now = Instant::now();
                        if mb.reap_stalled(now) {
                            (ctx.log)(&format!("[切片] {} 有段停滞, 尾巴转补发", ctx.host));
                            continue;
                        }
                        // 先切尾：rebalance 有「fill 非空就不切」的守卫，首块放行必须排在它后面。
                        let moved = mb.rebalance(now);
                        if moved > 0 {
                            let owner = mb.last_cut_owner.as_deref().unwrap_or("?");
                            // 留/切两端打点供核对。
                            let note = match mb.last_cut {
                                Some((kept, kept_ms, cut, cut_ms)) => format!(
                                    "留 {}KB 跑 {}ms / 切 {}KB 交快流 {}ms",
                                    kept / 1024,
                                    kept_ms,
                                    cut / 1024,
                                    cut_ms
                                ),
                                None => String::new(),
                            };
                            let trigger = if done_event { "速度落定" } else { "体检" };
                            (ctx.log)(&format!(
                                "[切片] {} 校准重分配({trigger}): {owner} {note} (共 {}KB)",
                                ctx.host,
                                moved / 1024
                            ));
                        }
                        // 测速落定（或兜底到期）→ 放行握持的首块进 fill。
                        // 与切尾的坑同拍入队，一起交派发器 take_fill 逐片起流。
                        let released = if mb.has_held() && (done_event || mb.held_timed_out(now)) {
                            let n = mb.release_held();
                            if n > 0 {
                                (ctx.log)(&format!(
                                    "[切片] {} 测速落定, 放行首块 {}KB 交派发器",
                                    ctx.host,
                                    n / 1024
                                ));
                            }
                            n
                        } else {
                            0
                        };
                        // 切了尾或放了首块 → 回循环顶部，派发器把新坑逐片起流。
                        if moved > 0 || released > 0 {
                            continue;
                        }
                    }
                    // 盯数据，顺带定时醒来收旁路结果、做体检。
                    let wake = tokio::select! {
                        Some(msg) = rx.recv() => Wake::Fetched(msg),
                        r = tokio::time::timeout(SPLIT_TICK, std::future::poll_fn(|cx| {
                            hyper::body::Body::poll_frame(std::pin::Pin::new(&mut mb), cx)
                        })) => match r {
                            Ok(polled) => Wake::Frame(polled),
                            Err(_) => Wake::Tick,
                        },
                    };
                    match wake {
                        Wake::Fetched(msg) => {
                            apply_fetched(&mut mb, &ctx, msg);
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

/// 镜像 URL：剥身份头、注入镜像 UA；占位符 {mirror}/{url}/{url_enc}/{owner}/{repo}/{ref}/{path}，无模板走前缀拼接。
fn mirror_url(mirror: &str, orig_url: &str) -> String {
    let tpl = crate::settings::mirror_template(mirror);
    if tpl.is_empty() {
        return format!("{mirror}/{orig_url}");
    }
    fill_template(tpl, mirror, orig_url)
}

/// {url_enc} 转义集：字母数字与 . - _ ~ 之外全转义(RFC 3986 unreserved)。
const UNRESERVED_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// 填模板：把原链接拆段（scheme://host/seg0/seg1/seg2/rest…）逐占位符替换。
fn fill_template(tpl: String, mirror: &str, orig_url: &str) -> String {
    let after_scheme = orig_url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(orig_url);
    let (_, path) = after_scheme.split_once('/').unwrap_or((after_scheme, ""));
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let owner = segs.first().copied().unwrap_or("");
    let repo = segs.get(1).copied().unwrap_or("");
    let reference = segs.get(2).copied().unwrap_or("");
    let path_rest = if segs.len() > 3 {
        segs[3..].join("/")
    } else {
        String::new()
    };
    let mut out = tpl
        .replace("{mirror}", mirror)
        .replace("{url}", orig_url)
        .replace("{owner}", owner)
        .replace("{repo}", repo)
        .replace("{ref}", reference)
        .replace("{path}", &path_rest);
    if out.contains("{url_enc}") {
        out = out.replace(
            "{url_enc}",
            &utf8_percent_encode(orig_url, UNRESERVED_SET).to_string(),
        );
    }
    out
}

/// 用法试探：样本套已知用法并发真拉，首个命中模板存档；样本用 README、不带 Range。
pub(crate) async fn discover_template(mirror: &str, log: &LogFn) -> Result<String, String> {
    const SAMPLE: &str =
        "https://raw.githubusercontent.com/zhidian-cmd/gitport-github/main/README.md";
    const USAGE_TEMPLATES: &[&str] = &[
        "{mirror}/{url}",
        "{mirror}/{url_enc}",
        "{mirror}/?url={url}",
        "{mirror}/?url={url_enc}",
        "{mirror}/gh/{owner}/{repo}@{ref}/{path}",
    ];
    (log)(&format!(
        "[镜像] {mirror} 用法试探开始({} 种已知用法, 并发)",
        USAGE_TEMPLATES.len()
    ));
    // 并发拉极小样本，按声明序取首个命中。
    let probes = USAGE_TEMPLATES.iter().map(|tpl| async move {
        let url = fill_template((*tpl).to_string(), mirror, SAMPLE);
        let mut verdict = String::new();
        match hyper::Request::builder()
            .method(http::Method::GET)
            .uri(&url)
            .header(http::header::USER_AGENT, MIRROR_UA)
            .body(protocol::empty_body())
        {
            Err(e) => verdict = format!("请求构造失败: {e}"),
            Ok(req) => match mirror_do(req, mirror, log).await {
                Err(e) => verdict = format!("拉取失败: {e}"),
                Ok(resp) => {
                    let status = resp.status();
                    let html = resp
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|t| t.contains("text/html"));
                    if !matches!(
                        status,
                        http::StatusCode::OK | http::StatusCode::PARTIAL_CONTENT
                    ) {
                        verdict = format!("状态 {status}");
                    } else if html {
                        verdict = "响应是 HTML(挑战/错误页)".to_string();
                    } else {
                        let mut body = resp.into_body();
                        let mut n = 0usize;
                        loop {
                            match http_body_util::BodyExt::frame(&mut body).await {
                                Some(Ok(f)) => {
                                    n += f.data_ref().map(|d| d.len()).unwrap_or(0);
                                }
                                Some(Err(e)) => {
                                    // 体流错误与 EOF 分开处理。
                                    verdict = format!("体流错误: {e}");
                                    break;
                                }
                                None => {
                                    if n == 0 {
                                        verdict = "响应体为空(0B EOF)".to_string();
                                    }
                                    break;
                                }
                            }
                            if n >= 16 {
                                break;
                            }
                        }
                        if verdict.is_empty() && n < 16 {
                            verdict = format!("数据只收到 {n}B");
                        }
                    }
                }
            },
        }
        (*tpl, verdict)
    });
    let results = futures_util::future::join_all(probes).await;
    for (tpl, verdict) in &results {
        if verdict.is_empty() {
            (log)(&format!("[镜像] {mirror} 用法试探命中: {tpl}"));
            return Ok((*tpl).to_string());
        }
        (log)(&format!("[镜像] {mirror} 模式 {tpl} 不符: {verdict}"));
    }
    Err("试遍已知用法都不匹配".to_string())
}

pub(in crate::server::mitm) fn mirror_request(
    out: &hyper::Request<BoxBody>,
    mirror: &str,
    orig_url: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    let url = mirror_url(mirror, orig_url);
    let mut builder = hyper::Request::builder().method(out.method()).uri(url);
    for (k, v) in out.headers() {
        let low = k.as_str().to_lowercase();
        if upstream::is_hop_by_hop(&low)
            || matches!(
                low.as_str(),
                "cookie"
                    | "authorization"
                    | "proxy-authorization"
                    | "host"
                    | "referer"
                    | "user-agent"
            )
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    // 剥原 UA 统一注入镜像 UA，防追加出两个 UA。
    builder = builder.header(
        http::header::USER_AGENT,
        http::HeaderValue::from_static(MIRROR_UA),
    );
    builder
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())
}
/// 单镜像取响应（响应头预算 5s，体流式）；直连切片救援也走这里。
pub(in crate::server::mitm) async fn mirror_do(
    req: hyper::Request<BoxBody>,
    mirror: &str,
    log: &LogFn,
) -> Result<hyper::Response<BoxBody>, String> {
    mirror_do_inner(req, mirror, log, false).await
}

async fn mirror_do_inner(
    req: hyper::Request<BoxBody>,
    mirror: &str,
    log: &LogFn,
    allow_full: bool,
) -> Result<hyper::Response<BoxBody>, String> {
    let had_range = req.headers().get("range").is_some();
    let client = upstream::mirror_client(log);
    let t0 = Instant::now();
    let timed = tokio::time::timeout(MIRROR_HEAD_TIMEOUT, client.request(req));
    let resp = match timed.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("镜像响应头预算超时".to_string()),
    };
    note_ttfb(mirror, t0.elapsed().as_millis() as u64);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    validate_mirror_response(had_range, resp.status().as_u16(), ct, allow_full)
        .map_err(|e| format!("{mirror} {e}"))?;
    let (parts, body) = resp.into_parts();
    let body = BoxBody::new(http_body_util::BodyExt::map_err(
        body,
        std::io::Error::other,
    ));
    Ok(hyper::Response::from_parts(parts, body))
}

/// 3xx/4xx = 不支持；超时/连接错误 = 失败。
fn calib_fail_label(e: &str) -> &'static str {
    if e.contains("状态 ") {
        "不支持"
    } else {
        "失败"
    }
}

/// 仅小文件域；模板失效会让镜像全判"不支持"。
pub const CALIBRATE_TEMPLATES: &[(&str, &str)] = &[
    (
        "raw.githubusercontent.com",
        "https://raw.githubusercontent.com/torvalds/linux/master/README",
    ),
    (
        "gist.githubusercontent.com",
        "https://gist.githubusercontent.com/octocat/6cad326836d38bd3a7ae/raw/db9c55113504e46fa076e7df3a04ce592e2e86d8/hello_world.rb",
    ),
    (
        "avatars.githubusercontent.com",
        "https://avatars.githubusercontent.com/u/1?v=4&size=64",
    ),
    (
        "user-images.githubusercontent.com",
        "https://user-images.githubusercontent.com/3098702/171232313-daa606f1-8fd6-4b0f-a20b-2cb93c43d19b.png",
    ),
    (
        "media.githubusercontent.com",
        "https://media.githubusercontent.com/media/blooop/bencher/7e3a628e0e2768acb16c9d14630dd389075323bd/docs/evidence_animation_options/a_morph_differences.svg",
    ),
];
pub static CALIB_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static CALIB_REPORT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn last_calibrate_report() -> String {
    CALIB_REPORT
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
}

pub fn set_calibrate_report(r: Option<String>) {
    if let Ok(mut g) = CALIB_REPORT.lock() {
        *g = r;
    }
}

/// CF 系镜像拦非浏览器 UA（裸 Mozilla/5.0 一律 403），镜像腿恒定浏览器 UA。
use crate::server::upstream::BROWSER_UA as MIRROR_UA;

fn mirror_get(uri: http::Uri) -> Result<hyper::Request<BoxBody>, String> {
    hyper::Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("user-agent", MIRROR_UA)
        .header("accept", "*/*")
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())
}

async fn calibrate_one(mirror: &str, tmpl: &str, log: &LogFn) -> Result<u16, String> {
    let uri: http::Uri = format!("{mirror}/{tmpl}")
        .parse()
        .map_err(|e| format!("URL 解析失败: {e}"))?;
    let resp = mirror_do(mirror_get(uri)?, mirror, log).await?;
    Ok(resp.status().as_u16())
}

/// 毫秒小者优；失败项负数沉底。
fn rank_by_ttfb(rows: &mut [(String, i64)]) {
    rows.sort_by_key(|(_, ms)| (*ms < 0, ms.unsigned_abs()));
}

/// 逐 host 串行校准（跨链并发互相污染测量）。
pub async fn calibrate_chains(log: &LogFn) -> String {
    let chains = pool::mirror_chains_snapshot();
    let mut report = String::new();
    for (host, chain) in chains {
        if pool::route::is_big_file_host(&host) {
            continue; // 大文件域由 ECT 接管，不合成测速
        }
        let Some((_, tmpl)) = CALIBRATE_TEMPLATES.iter().find(|(h, _)| *h == host) else {
            continue;
        };
        let mut rows: Vec<(String, i64)> = Vec::new();
        for m in &chain {
            let t0 = Instant::now();
            let res = calibrate_one(m, tmpl, log).await;
            let ms = t0.elapsed().as_millis() as i64;
            match res {
                Ok(st) => {
                    (log)(&format!("[校准] {host} {m} {ms}ms {st}"));
                    rows.push((m.clone(), ms));
                }
                Err(e) => {
                    (log)(&format!("[校准] {host} {m} {}({e})", calib_fail_label(&e)));
                    rows.push((m.clone(), -(ms.max(1))));
                }
            }
        }
        rank_by_ttfb(&mut rows);
        let new_chain: Vec<String> = rows.iter().map(|(m, _)| m.clone()).collect();
        let summary: Vec<String> = rows
            .iter()
            .map(|(m, v)| {
                if *v >= 0 {
                    format!("{}({}ms)", m.trim_start_matches("https://"), v)
                } else {
                    format!("{}(失败)", m.trim_start_matches("https://"))
                }
            })
            .collect();
        report.push_str(&format!("{host}\n  {}\n", summary.join(" -> ")));
        pool::set_mirror_chain(&host, &new_chain, "校准");
    }
    if report.is_empty() {
        "无可校准的镜像链".to_string()
    } else {
        report
    }
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/mirror.rs"]
mod tests;
