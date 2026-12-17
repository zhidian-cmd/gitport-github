//! 独立来源编排：每个来源一个独立任务、独占一条 detach 连接，共享任务表传 total 与起跑片。
//! 不进连接池、不做副本、不测速、不扩容。片数=通道数，按通道数平均分，每个通道只领一片下到底。

use super::*;
use crate::robot::hands::Dialed;
use crate::server::upstream::{self};
use http_body_util::BodyExt;
use std::io::Write as _;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 探测等首帧预算（确认这个源真能吐数据，拿到即掐流丢弃）。
const PROBE_FRAME_BUDGET: Duration = Duration::from_secs(12);
/// 下载读单帧预算（服务端间歇给字节也算，别太激进）。
const FRAME_BUDGET: Duration = Duration::from_secs(30);
/// 火警阈值：静默 > max(中位间隙×k, 下限) 即触警下架。自校准基线——慢通道中位间隙大，不误杀；
/// 四轮实测健康帧间隙全在毫秒级，2s 下限 = 百倍裕度。
const READ_GAP_K: f64 = 8.0;
const READ_GAP_FLOOR: Duration = Duration::from_secs(2);
/// 等 total / 等片的轮询间隔。
const POLL: Duration = Duration::from_millis(80);
/// 跟跳上限，防环。
const MAX_HOPS: u8 = 6;
/// 主循环无进展判失败的轮数（200ms × 300 = 60s）。
const NO_PROGRESS_ROUNDS: u32 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpanState {
    Free,
    Busy,
    Done,
}

struct Span {
    start: u64,
    end: u64,
    state: SpanState,
}

struct SourceStat {
    label: String,
    done: u64,
    alive: bool,
}

struct TaskTable {
    /// 探大小任务是否已被领（互斥独占，一条记录一人领）。
    probe_claimed: bool,
    /// 探大小定案的总长（None = 没定案）。
    total: Option<u64>,
    /// 服务器给的文件名。
    name: Option<String>,
    /// 起跑片：按通道数平均分，每通道恰好一片。
    spans: Vec<Span>,
    /// 分片是否已就绪（建连全部结束 + total 定案后切一次）。
    spans_ready: bool,
    /// 建连成功的通道数。
    built_count: usize,
    /// 每来源状态（UI 用）。
    sources: Vec<SourceStat>,
    /// 还在跑的来源任务数。
    alive_workers: usize,
    /// 取消/收尾信号。
    cancel: bool,
    /// 警报钟：异常来源自毁、片回队时敲响，挂起的领片线程醒来抢片。
    /// Arc 化：锁内克隆出句柄再挂起等待，避免 std 锁守卫跨 await（!Send）。
    bell: Arc<tokio::sync::Notify>,
}

impl TaskTable {
    fn new() -> Self {
        Self {
            probe_claimed: false,
            total: None,
            name: None,
            spans: Vec::new(),
            spans_ready: false,
            built_count: 0,
            sources: Vec::new(),
            alive_workers: 0,
            cancel: false,
            bell: Arc::new(tokio::sync::Notify::new()),
        }
    }
    fn all_done(&self) -> bool {
        self.spans_ready
            && !self.spans.is_empty()
            && self.spans.iter().all(|s| s.state == SpanState::Done)
    }
}

/// 按通道数平均分：n 个通道切 n 片，首尾相接、末片恰吃到 total。
fn plan_spans(total: u64, channels: usize) -> Vec<Span> {
    let n = channels.max(1);
    let chunk = total.div_ceil(n as u64).max(1);
    (0..n)
        .map(|i| {
            let start = (i as u64 * chunk).min(total);
            Span {
                start,
                end: ((i + 1) as u64 * chunk).min(total).max(start),
                state: SpanState::Free,
            }
        })
        .collect()
}

enum SourceKind {
    Mirror {
        prefix: String,
        template: String,
        orig_url: String,
    },
    Direct {
        url: String,
    },
}

impl SourceKind {
    fn initial_url(&self) -> String {
        match self {
            SourceKind::Mirror {
                prefix,
                template,
                orig_url,
            } => mirror_url(prefix, template, orig_url),
            SourceKind::Direct { url } => url.clone(),
        }
    }
}

/// 收集来源：镜像读 settings.json（on && !invalid），直连从原 URL 拨。
fn collect_sources(url: &str) -> Vec<(String, SourceKind)> {
    let mut out: Vec<(String, SourceKind)> = crate::settings::worker_mirrors()
        .into_iter()
        .filter(|w| w.on && !w.invalid)
        .map(|w| {
            (
                host_of(&w.url),
                SourceKind::Mirror {
                    prefix: w.url.clone(),
                    template: w.template.clone(),
                    orig_url: url.to_string(),
                },
            )
        })
        .collect();
    out.push(("直连".to_string(), SourceKind::Direct { url: url.to_string() }));
    out
}

/// 分段下载 h1 腿：表内走无SNI 串发（游标/候选照旧，3b0bef8 配方），表外走 SNI=host 现成 h1 拨号。
/// 返回 (裸 TLS 连接, 端点描述)；hyper http1 握手交给 h1_stream。
async fn dial_h1(host: &str, log: &LogFn) -> Result<(Dialed, String), String> {
    if crate::robot::route::dial_targets(host).is_some() {
        let (d, ip) = crate::robot::serial_dial_skip(
            crate::robot::DialSkip {
                host,
                tls_handshake: true,
                h1: true,
            },
            Some(log),
        )
        .await?;
        Ok((d, ip))
    } else {
        let tls = crate::robot::hands::dial_host_h1(host)
            .await
            .map_err(|e| e.to_string())?;
        Ok((Dialed::Tls(tls), host.to_string()))
    }
}

/// h1 单发：一条连接一个请求（连接随响应体用完即弃），响应头预算内未到即超时。
async fn h1_stream(
    dialed: Dialed,
    req: hyper::Request<upstream::BoxBody>,
    budget: Duration,
) -> Result<(hyper::Response<upstream::BoxBody>, u64), String> {
    let t0 = Instant::now();
    match tokio::time::timeout(budget, upstream::h1_send(dialed, req)).await {
        Ok(r) => r.map(|resp| (resp, t0.elapsed().as_millis() as u64)),
        Err(_) => Err(upstream::ERR_BUDGET_TIMEOUT.to_string()),
    }
}

/// 探大小：用本任务独占连接发 256KB Range，遇真 3xx 才重拨重跑，拿到 total + 文件名即掐流（数据不写盘）。
async fn probe_size(
    up: &mut Option<Dialed>,
    url: &mut String,
    log: &LogFn,
) -> Result<(u64, Option<String>), String> {
    for _ in 0..MAX_HOPS {
        let req = range_req(url, 0, super::probe::PROBE_LEN)
            .map_err(|e| format!("请求构造失败: {e}"))?;
        // h1 一条连接一个请求：首跳用建连现成连接，跳转后每跳新拨，用完即弃。
        let dialed = match up.take() {
            Some(d) => d,
            None => {
                let h = host_of(url);
                dial_h1(&h, log)
                    .await
                    .map_err(|e| format!("重拨 {h} 失败: {e}"))?
                    .0
            }
        };
        let (resp, _ms) = h1_stream(dialed, req, HEAD_BUDGET)
            .await
            .map_err(|e| format!("取响应头失败: {e}"))?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .ok_or_else(|| format!("跳转 {} 无 Location", resp.status()))?;
            let new_url = resolve_location(url, &loc);
            let new_host = host_of(&new_url);
            (log)(&format!("[探路] 跳转 → {new_host}, 重拨重跑试探"));
            *url = new_url;
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!("非成功状态 {}", resp.status()));
        }
        let total = first_win::total_of(&resp);
        if total == 0 {
            return Err("总长为 0（缺 Content-Range/Content-Length）".to_string());
        }
        let name = disposition_name(resp.headers());
        // 确认这条流真能吐首帧；首帧写入 part(0)（span0 从已有长度续传），数据不浪费。
        let (frame, _) =
            first_win::first_data_frame(resp.into_body(), Instant::now() + PROBE_FRAME_BUDGET)
                .await;
        let head = match frame {
            first_win::FirstFrame::Got(b) => b,
            _ => return Err("探测首帧未到".to_string()),
        };
        {
            let (mut f, _) = cache::open_part_append(0)
                .map_err(|e| format!("首包落盘失败: {e}"))?;
            f.write_all(&head)
                .map_err(|e| format!("首包写盘失败: {e}"))?;
            (log)(&format!("[探路] 首包 {}B 已落盘", head.len()));
        }
        return Ok((total, name));
    }
    Err("跟跳次数超限".to_string())
}

enum SpanErr {
    /// 断流/写盘/超时：本片失败退出（不重拨、不退还）。
    Net(String),
}

/// 用本任务独占连接下一片：从分片文件已有长度续传，逐帧顺序写盘。
async fn download_span(
    url: &str,
    start: u64,
    end: u64,
    table: &Arc<Mutex<TaskTable>>,
    idx: usize,
    log: &LogFn,
) -> Result<(), SpanErr> {
    let (mut file, have) =
        cache::open_part_append(start).map_err(|e| SpanErr::Net(format!("开分片失败: {e}")))?;
    let mut written = have;
    if start + written >= end {
        return Ok(());
    }
    // 万金油线程：拨 → 发 → 对方让找别人就记新址、弃旧连接、新拨再发（上限 MAX_HOPS 防环）；
    // 镜像 200 直出不触发分支，零开销。跟跳与探测同款；每片独占一条【新拨】h1 连接，
    // 持有闲置会被对端回收（直连 20.233.83.145 实证），连接永不过夜。
    let mut url = url.to_string();
    let meter_label = table.lock().unwrap().sources[idx].label.clone();
    let (resp, meter) = 'ok: {
        let mut m: Option<Arc<meter::Meter>> = None;
        for _ in 0..MAX_HOPS {
            let req = range_req(&url, start + written, end)
                .map_err(|e| SpanErr::Net(format!("请求构造失败: {e}")))?;
            let (dialed, _) = dial_h1(&host_of(&url), log)
                .await
                .map_err(|e| SpanErr::Net(format!("建连失败: {e}")))?;
            let cur = meter::open(&meter_label); // 每条腿开表；跳转腿零采样即弃
            let (r, _ms) = h1_stream(dialed, req, HEAD_BUDGET)
                .await
                .map_err(|e| SpanErr::Net(format!("取响应头失败: {e}")))?;
            if r.status().is_redirection() {
                let loc = r
                    .headers()
                    .get(http::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                    .ok_or_else(|| SpanErr::Net("跳转无 Location".to_string()))?;
                let new_url = resolve_location(&url, &loc);
                (log)(&format!(
                    "[片路] 跳转 {} → {}, 重拨再发",
                    host_of(&url),
                    host_of(&new_url)
                ));
                url = new_url;
                meter::discard(&cur);
                continue;
            }
            m = Some(cur);
            break 'ok (r, m.expect("206 腿必已开表"));
        }
        return Err(SpanErr::Net("跟跳次数超限".to_string()));
    };
    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
        return Err(SpanErr::Net(format!(
            "期望 206 实得 {}",
            resp.status()
        )));
    }
    let mut body = resp.into_body();
    loop {
        if table.lock().unwrap().cancel {
            return Err(SpanErr::Net("取消".to_string()));
        }
        // 自适应预算：静默 > max(中位间隙×k, 下限) 即触警（TTFB 期无样本按上限给足耐心）。
        let budget = meter.read_budget(READ_GAP_K, READ_GAP_FLOOR, FRAME_BUDGET);
        let frame = tokio::time::timeout(budget, body.frame()).await;
        match frame {
            Ok(Some(Ok(f))) => {
                let d = match f.into_data() {
                    Ok(d) => d,
                    Err(_) => continue, // 尾帧：本片体尽
                };
                if d.is_empty() {
                    continue;
                }
                let n = (d.len() as u64).min(end - start - written) as usize;
                file.write_all(&d[..n])
                    .map_err(|e| SpanErr::Net(format!("写盘失败: {e}")))?;
                meter.record(d.len() as u64); // 数据包到达：大小+时刻入轴
                written += n as u64;
                {
                    let mut t = table.lock().unwrap();
                    t.sources[idx].done += n as u64;
                }
                TOTAL_DONE.fetch_add(n as u64, Ordering::Relaxed);
            }
            Ok(Some(Err(e))) => return Err(SpanErr::Net(format!("流错误: {e}"))),
            Ok(None) => {
                if written >= end - start {
                    break;
                }
                return Err(SpanErr::Net("流提前结束".to_string()));
            }
            Err(_) => {
                // 火警：静默超预算 = 异常定案。烙警报、封板、片回队、敲钟、自毁。
                let reason = format!("静默超预算 {}ms", budget.as_millis());
                meter.fire_alarm(&reason);
                meter.seal();
                {
                    let mut t = table.lock().unwrap();
                    if let Some(s) = t.spans.iter_mut().find(|s| s.start == start) {
                        s.state = SpanState::Free; // 未完成片回队，交给最快通道
                    }
                }
                table.lock().unwrap().bell.notify_waiters(); // 钟声：挂起的领片线程醒来抢回队片
                (log)(&format!(
                    "[警报] 通道#{} {meter_label} {reason}, 片 [{start}, {end}) 回队, 来源下架",
                    meter.id
                ));
                return Err(SpanErr::Net("静默超预算, 片已回队".to_string()));
            }
        }
        if written >= end - start {
            break;
        }
    }
    let _ = file.flush();
    meter.seal();
    if let Some((first_ms, total_b, frames, total_ms)) = meter.summary() {
        let (rate, _iqr) = meter.robust_rate();
        (log)(&format!(
            "[meter] 通道#{} {meter_label}: 首帧 {first_ms}ms, {frames} 帧 {total_b}B / {total_ms}ms, 中位速率 {rate:.0}B/ms",
            meter.id
        ));
    }
    Ok(())
}

enum PhaseA {
    Probe,
    Wait,
    Go,
}

/// 一个来源的完整生命周期：拨独占连接 → 抢探大小 → 领唯一一片下到底。
async fn source_worker(
    idx: usize,
    label0: String,
    kind: SourceKind,
    table: Arc<Mutex<TaskTable>>,
    log: LogFn,
) {
    // 退出即销活：无论拨号成功与否、探大小/下载哪条路径 return，都减一，主循环不会误判。
    struct AliveGuard(Arc<Mutex<TaskTable>>, usize);
    impl Drop for AliveGuard {
        fn drop(&mut self) {
            let mut t = self.0.lock().unwrap();
            t.sources[self.1].alive = false;
            t.alive_workers = t.alive_workers.saturating_sub(1);
        }
    }
    let _alive = AliveGuard(table.clone(), idx);

    let mut url = kind.initial_url();
    let host = host_of(&url);
    let (conn, endpoint) = match dial_h1(&host, &log).await {
        Ok((d, ep)) => (d, ep),
        Err(e) => {
            (log)(&format!("[建连] {label0} ❌ {e}"));
            return;
        }
    };
    (log)(&format!("[建连] {label0} ✅h1 {endpoint}"));
    let label = if label0 == "直连" {
        format!("直连 {endpoint}")
    } else {
        label0
    };
    let mut up = Some(conn);
    {
        let mut t = table.lock().unwrap();
        t.sources[idx].label = label.clone();
        t.sources[idx].alive = true;
        t.built_count += 1; // 建连成功，登记为现成通道
    }

    // 阶段 A：查表抢探大小——领到就探（互斥独占），领不到就等 total 定案。
    loop {
        let act = {
            let t = table.lock().unwrap();
            if t.cancel {
                break;
            }
            if t.total.is_some() {
                PhaseA::Go
            } else if t.probe_claimed {
                PhaseA::Wait
            } else {
                PhaseA::Probe
            }
        };
        match act {
            PhaseA::Go => break,
            PhaseA::Wait => tokio::time::sleep(POLL).await,
            PhaseA::Probe => {
                // 二次确认：从判断到认领之间可能被别的任务抢走。
                let claimed = {
                    let mut t = table.lock().unwrap();
                    if !t.probe_claimed {
                        t.probe_claimed = true;
                        true
                    } else {
                        false
                    }
                };
                if !claimed {
                    continue;
                }
                match probe_size(&mut up, &mut url, &log).await {
                    Ok((total, name)) => {
                        // 只记结果与文件名；分片由主循环在"建连全结束"后按通道数切。
                        let mut t = table.lock().unwrap();
                        t.total = Some(total);
                        t.name = name;
                        (log)(&format!(
                            "[来源] {label} 探得 total={total}B (首包已落盘)"
                        ));
                        break;
                    }
                    Err(e) => {
                        (log)(&format!("[来源] {label} 探大小失败: {e}, 让位重试"));
                        // 销毁任务记录、放回表里让别人领——只留结果（total）的约定不变。
                        table.lock().unwrap().probe_claimed = false;
                        tokio::time::sleep(POLL).await;
                    }
                }
            }
        }
    }

    // 等分片就绪：建连全部结束 + total 定案，主循环按通道数切好后置 spans_ready。
    loop {
        let ready = {
            let t = table.lock().unwrap();
            (t.spans_ready, t.cancel)
        };
        if ready.0 || ready.1 {
            break;
        }
        tokio::time::sleep(POLL).await;
    }
    if table.lock().unwrap().cancel {
        return;
    }

    // 领片循环：领到就下到底；完成后回队领下一片；无片可领就挂起等钟声——
    // 异常来源自毁、片回队时敲钟（Notify），挂起线程醒来抢片（先抢先得，精确“最快优先”后置）。
    loop {
        if table.lock().unwrap().cancel {
            return;
        }
        let got = {
            let mut t = table.lock().unwrap();
            let s = t.spans.iter_mut().find(|s| s.state == SpanState::Free);
            s.map(|s| {
                s.state = SpanState::Busy;
                (s.start, s.end)
            })
        };
        let Some((start, end)) = got else {
            // 无片：挂钟声（5s 兜底重查，防错过 notify 的竞态）；完成/失败由主循环 abort。
            let bell = table.lock().unwrap().bell.clone();
            tokio::select! {
                _ = bell.notified() => continue,
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
            }
        };
        match download_span(&url, start, end, &table, idx, &log).await {
            Ok(()) => {
                let mut t = table.lock().unwrap();
                if let Some(s) = t.spans.iter_mut().find(|s| s.start == start) {
                    s.state = SpanState::Done;
                }
                (log)(&format!("[来源] {label} 片完成 [{start}, {end})"));
                // 完成不退场：回队领下一片（快通道闲着就是浪费）。
            }
            Err(SpanErr::Net(e)) => {
                // 片未完成即回队（用户语义：异常来源下架，活片交给其他通道）。
                // 守卫：仍 Busy 才回队——Free 说明警报路径已回队（可能已被领走），不动，防两个写者。
                let requeued = {
                    let mut t = table.lock().unwrap();
                    match t.spans.iter_mut().find(|s| s.start == start) {
                        Some(s) if s.state == SpanState::Busy => {
                            s.state = SpanState::Free;
                            true
                        }
                        _ => false,
                    }
                };
                if requeued {
                    table.lock().unwrap().bell.notify_waiters();
                    (log)(&format!(
                        "[来源] {label} 片中断: {e}, 来源下架, 片 [{start}, {end}) 回队"
                    ));
                } else {
                    (log)(&format!("[来源] {label} 片中断: {e}, 出局"));
                }
                return; // 自毁
            }
        }
    }
}

/// run() 存活期间挂着所有来源任务，返回即 abort，不留后台。
struct WorkerGuard(Vec<tokio::task::JoinHandle<()>>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// 新的分段编排入口。
pub(crate) async fn run(url: &str, path: &str, log: &LogFn) -> Result<(), String> {
    TOTAL_DONE.store(0, Ordering::Relaxed);
    let _ui = spawn_speed_sampler(|speed, now| {
        set_status(|s| {
            s.speed = speed;
            s.done = now;
            if s.total > 0 {
                s.percent = now as f64 / s.total as f64 * 100.0;
            }
        });
    });

    // 清旧残留：断点只认本次（探测数据不写盘，分片从 0 起）。
    cache::reset()?;

    let table = Arc::new(Mutex::new(TaskTable::new()));
    let sources = collect_sources(url);
    {
        let mut t = table.lock().unwrap();
        t.sources = sources
            .iter()
            .map(|(label, _)| SourceStat {
                label: label.clone(),
                done: 0,
                alive: false,
            })
            .collect();
        // spawn 前先按来源数登记，避免主循环首拍 worker 还没建连就误判全灭。
        t.alive_workers = sources.len();
    }
    set_status(|s| {
        s.stage = "探测大小".to_string();
        s.channels = Vec::new(); // 面板只显示在建通道：建连 ✅ 后由主循环逐拍填充
    });

    let mut handles = Vec::new();
    for (idx, (label, kind)) in sources.into_iter().enumerate() {
        let t = table.clone();
        let log = log.clone();
        handles.push(tokio::spawn(async move {
            source_worker(idx, label, kind, t, log).await;
        }));
    }
    let _guard = WorkerGuard(handles);

    // 主循环：建连全结束后按通道数切片、刷 UI、认领取消、判完成/失败。
    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_done = 0u64;
    let mut no_progress = 0u32;
    loop {
        ticker.tick().await;
        if cancelled() {
            table.lock().unwrap().cancel = true;
            let _ = std::fs::remove_dir_all(cache::cache_dir());
            set_status(|s| {
                s.running = false;
                s.stage = "已取消".to_string();
            });
            return Ok(());
        }
        // total 定案 + 所有能建连的通道都建完 → 按现成通道数平均分，切一次。
        {
            let mut t = table.lock().unwrap();
            if !t.spans_ready
                && t.total.is_some()
                && t.built_count > 0
                && t.built_count == t.alive_workers
            {
                let total = t.total.unwrap();
                t.spans = plan_spans(total, t.built_count);
                t.spans_ready = true;
                (log)(&format!(
                    "[下载器] 总 {total}B, {} 个通道按通道数均分 {} 片",
                    t.built_count,
                    t.spans.len()
                ));
            }
        }
        let (all_done, alive, total) = {
            let t = table.lock().unwrap();
            (t.all_done(), t.alive_workers, t.total.unwrap_or(0))
        };
        let done = TOTAL_DONE.load(Ordering::Relaxed);
        set_status(|s| {
            s.total = total;
            s.done = done;
            if total > 0 {
                s.percent = done as f64 / total as f64 * 100.0;
            }
            s.stage = if total == 0 { "探测大小" } else { "下载中" }.to_string();
            s.channels = table
                .lock()
                .unwrap()
                .sources
                .iter()
                .filter(|c| c.alive) // 面板只显示正在工作的来源：建连 ✅ 才上榜，出局/干完即消失
                .map(|c| ChannelInfo {
                    label: c.label.clone(),
                    done: c.done,
                    alive: c.alive,
                })
                .collect();
        });
        if all_done {
            break;
        }
        if done > last_done {
            last_done = done;
            no_progress = 0;
        } else {
            no_progress += 1;
        }
        if alive == 0 {
            return Err(format!("所有来源退出, 进度停在 {done}/{total}B"));
        }
        if no_progress >= NO_PROGRESS_ROUNDS {
            table.lock().unwrap().cancel = true;
            return Err(format!("长时间无进展（落盘停在 {done}B）"));
        }
    }

    // 收尾：合并前自检首尾相接 + 总长吻合，不写半个坏文件。
    let (total, name) = {
        let t = table.lock().unwrap();
        (t.total.unwrap(), t.name.clone())
    };
    let full_path = target_path_named_or_url(path, url, name.as_deref())?;
    let written = cache::merge(&full_path, total)?;
    let _ = std::fs::remove_dir_all(cache::cache_dir());
    (log)(&format!("[下载器] 完成: {} ({written}B)", full_path.display()));
    set_status(|s| {
        s.running = false;
        s.stage = "完成".to_string();
        s.done = total;
        s.percent = 100.0;
        for c in s.channels.iter_mut() {
            c.alive = false;
        }
    });
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_worker.rs"]
mod tests;
