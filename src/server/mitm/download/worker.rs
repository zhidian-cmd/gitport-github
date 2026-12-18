//! 多来源分段编排：每个来源一条探路任务，探路成功后转为该来源第 0 条常驻通道；
//! 派发器按 ECT 给空闲/忙碌通道派片，或在需要时登记新通道并另起独立任务拨号承接。
//! 每条通道各自持有常驻 h1 连接，片完待机复用；共享任务表传递 total、片状态与速度档案。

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
/// 爬坡预算：首帧未到的等待上限。实测健康首帧 ≤5.3s；12~26s 的滞留者 5s 割掉，片回队零损失。
const TTFB_BUDGET: Duration = Duration::from_secs(5);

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChanState {
    /// 协调者待拨（派发器新建中标）。
    Dial,
    /// 待机：连接健在，等指派。
    Idle,
    /// 在途：正在跑片。
    Busy,
}

/// 通道档案（派发器/调度拍读；子任务事件写）。
struct ChanStat {
    /// 全局通道号。
    id: u64,
    state: ChanState,
    /// 在途字节（当前片剩余，帧循环事件写）。
    in_flight: u64,
    /// 派发器指派的片（含排队；子任务取走即清）。
    assigned: Option<(u64, u64)>,
    /// 当前片起点（片中断回队定位用）。
    cur_span: Option<u64>,
    /// 最近一片的 meter 轴号（2.5s 调度拍查速用，第一手）。
    last_meter: Option<u64>,
}

static CHAN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct SourceStat {
    label: String,
    /// 来源初始下载地址（镜像拼好或直连原址），新建通道据此自行拨号。
    base_url: String,
    done: u64,
    alive: bool,
    /// T1 建连耗时 ms（最近一次拨号事件写）。
    t1_ms: u64,
    /// T2 爬坡耗时 ms（最近一片首帧事件写）。
    t2_ms: u64,
    /// 鲁棒速度 B/ms（近 3 片中位速率取中位，事件写）。
    speed: f64,
    /// 近期各片中位速率（≤3 条，算 speed 用）。
    rates: Vec<f64>,
    /// 通道群（一源多通道）。
    chans: Vec<ChanStat>,
    /// 来源死刑信号（任一通道警报触发，协调者收拾后自毁）。
    dying: bool,
    /// 派发唤醒钟（指派/新建/死刑时敲）。
    waker: Arc<tokio::sync::Notify>,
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
    /// 警报钟：异常来源自毁、片回队时敲响，主流程派发器醒来派片。
    /// Arc 化：锁内克隆出句柄再挂起等待，避免 std 锁守卫跨 await（!Send）。
    bell: Arc<tokio::sync::Notify>,
    /// 起步任务表全领完 = true：表使命结束，后续片归派发器（结构上不可回到表时代）。
    dispatch_era: bool,
    /// 流式模式：探路发现 200 不支持 Range，单源写到底；其他来源线程据此自毁。
    streaming: bool,
    /// 流式线程是否已收工（成功或失败）。
    stream_done: bool,
    /// 流式失败原因。
    stream_error: Option<String>,
    /// 流式成功落盘字节。
    stream_written: u64,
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
            dispatch_era: false,
            streaming: false,
            stream_done: false,
            stream_error: None,
            stream_written: 0,
        }
    }
    fn all_done(&self) -> bool {
        self.spans_ready
            && !self.spans.is_empty()
            && self.spans.iter().all(|s| s.state == SpanState::Done)
    }
}

/// 按通道号定位来源内通道档案。
fn chan_mut<'a>(t: &'a mut TaskTable, idx: usize, chan_id: u64) -> Option<&'a mut ChanStat> {
    t.sources
        .get_mut(idx)?
        .chans
        .iter_mut()
        .find(|c| c.id == chan_id)
}

/// 该通道是否仍在来源通道档案里（来源下架清空通道后即为 false）。
fn chan_alive(t: &TaskTable, idx: usize, chan_id: u64) -> bool {
    t.sources
        .get(idx)
        .map(|s| s.chans.iter().any(|c| c.id == chan_id))
        .unwrap_or(false)
}

/// 来源死刑（锁内只执行一次）：把该来源所有通道手上的在途/排队片放回队列，
/// 清空通道档案并唤醒其通道任务与主派发器；返回本次回队的片数（已判死返回 None）。
fn kill_source(t: &mut TaskTable, idx: usize) -> Option<usize> {
    if t.sources[idx].dying {
        return None;
    }
    t.sources[idx].dying = true;
    let starts: Vec<u64> = t.sources[idx]
        .chans
        .iter()
        .flat_map(|c| c.cur_span.into_iter().chain(c.assigned.map(|(s, _)| s)))
        .collect();
    let mut requeued = 0usize;
    for start in starts {
        if let Some(s) = t
            .spans
            .iter_mut()
            .find(|s| s.start == start && s.state == SpanState::Busy)
        {
            s.state = SpanState::Free;
            requeued += 1;
        }
    }
    t.sources[idx].chans.clear();
    t.sources[idx].waker.notify_waiters();
    t.bell.notify_waiters();
    Some(requeued)
}

/// 新建通道拨号失败：把它预派的那片放回队列（通道可能已被来源死刑清掉，返回 None）。
fn requeue_assigned(t: &mut TaskTable, idx: usize, chan_id: u64) -> Option<(u64, u64)> {
    let se = {
        let c = chan_mut(t, idx, chan_id)?;
        c.assigned.take()?
    };
    if let Some(s) = t
        .spans
        .iter_mut()
        .find(|s| s.start == se.0 && s.state == SpanState::Busy)
    {
        s.state = SpanState::Free;
    }
    t.bell.notify_waiters();
    Some(se)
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

/// 收集来源：镜像读 settings.json（on && !invalid），直连从原 URL 拨；带 token 的链接只走直连。
fn collect_sources(url: &str) -> Vec<(String, SourceKind)> {
    let mut out: Vec<(String, SourceKind)> = if probe::has_token(url) {
        Vec::new()
    } else {
        crate::settings::worker_mirrors()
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
            .collect()
    };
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

/// h1 单发已退役：常驻通道复用走 upstream::h1_send_on，新拨走 h1_connect + h1_send_on。

/// 片当前终点（切尾会缩段，跑片体每帧重读；须在未持有表锁时调用）。
fn span_end(table: &Arc<Mutex<TaskTable>>, start: u64) -> u64 {
    table
        .lock()
        .unwrap()
        .spans
        .iter()
        .find(|s| s.start == start)
        .map(|s| s.end)
        .unwrap_or(start)
}

/// 探路结果：206 分段（total 必知）/ 200 流式（total=0 表示总长未知，保留响应体接着写）。
enum ProbeOutcome {
    Segmented {
        total: u64,
        name: Option<String>,
    },
    Stream {
        body: upstream::BoxBody,
        head: bytes::Bytes,
        total: u64,
        name: Option<String>,
    },
}

/// 探大小：复用待机连接发 256KB Range（复用失败降级新拨），遇真 3xx 才重拨重跑。
/// 206 记总长+文件名并把首帧落进 part(0)；200 表示不支持 Range，保留响应体与首帧走流式。
async fn probe_size(
    conn: &mut Option<upstream::H1Sender>,
    url: &mut String,
    log: &LogFn,
) -> Result<ProbeOutcome, String> {
    for _ in 0..MAX_HOPS {
        // 首跳复用待机连接；跳转换 host 必弃旧连接。
        let resp = match conn.as_mut() {
            Some(s) => {
                let req = range_req(url, 0, super::probe::PROBE_LEN)
                    .map_err(|e| format!("请求构造失败: {e}"))?;
                match upstream::h1_send_on(s, req, HEAD_BUDGET).await {
                    Ok(pair) => pair,
                    Err(_) => {
                        // 待机连接已死（服务端回收）：弃之新拨一次
                        *conn = None;
                        let h = host_of(url);
                        let (dialed, _) = dial_h1(&h, log)
                            .await
                            .map_err(|e| format!("重拨 {h} 失败: {e}"))?;
                        let mut s = upstream::h1_connect(dialed).await?;
                        let req = range_req(url, 0, super::probe::PROBE_LEN)
                            .map_err(|e| format!("请求构造失败: {e}"))?;
                        upstream::h1_send_on(&mut s, req, HEAD_BUDGET).await?
                    }
                }
            }
            None => {
                let h = host_of(url);
                let (dialed, _) = dial_h1(&h, log)
                    .await
                    .map_err(|e| format!("重拨 {h} 失败: {e}"))?;
                let mut s = upstream::h1_connect(dialed).await?;
                let req = range_req(url, 0, super::probe::PROBE_LEN)
                    .map_err(|e| format!("请求构造失败: {e}"))?;
                upstream::h1_send_on(&mut s, req, HEAD_BUDGET).await?
            }
        };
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
            *conn = None; // 换 host：旧连接必弃
            *url = new_url;
            continue;
        }
        if !probe::usable(&resp) {
            return Err(format!("非文件响应 {}", resp.status()));
        }
        let kind = probe::classify_status(resp.status())?;
        let total = probe::total_of(&resp);
        let name = disposition_name(resp.headers());
        // 确认这条流真能吐首帧；分段首帧写 part(0) 不浪费，流式保留 body 继续写。
        let (frame, body) =
            probe::first_data_frame(resp.into_body(), Instant::now() + PROBE_FRAME_BUDGET).await;
        let head = match frame {
            probe::FirstFrame::Got(b) => b,
            probe::FirstFrame::FrameErr(e) => return Err(format!("探测首帧失败: {e}")),
            probe::FirstFrame::Ended => return Err("探测首帧前流已结束".to_string()),
            probe::FirstFrame::Timeout => return Err("探测首帧超时".to_string()),
        };
        match kind {
            probe::ProbeKind::Segmented => {
                if total == 0 {
                    return Err("总长为 0（缺 Content-Range/Content-Length）".to_string());
                }
                {
                    let (mut f, _) = cache::open_part_append(0)
                        .map_err(|e| format!("首包落盘失败: {e}"))?;
                    f.write_all(&head)
                        .map_err(|e| format!("首包写盘失败: {e}"))?;
                    (log)(&format!("[探路] 首包 {}B 已落盘", head.len()));
                }
                return Ok(ProbeOutcome::Segmented { total, name });
            }
            probe::ProbeKind::Stream => {
                return Ok(ProbeOutcome::Stream { body, head, total, name });
            }
        }
    }
    Err("跟跳次数超限".to_string())
}

/// 流式临时文件守卫：异常/取消/任务被 abort 时删除半成品，成功后解除武装。
/// 注意声明顺序要早于 File，确保 Windows 上先关文件再删。
struct TempCleanup {
    path: std::path::PathBuf,
    armed: bool,
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// 200 单流写盘：首帧已到手，余下响应体逐帧写临时文件，写完改名；总长已知时校验长度。
/// 取消只看任务表状态（全局取消标志由主循环消费）；读帧按 FRAME_BUDGET 兜底不无限等。
async fn stream_to_file(
    mut body: upstream::BoxBody,
    head: bytes::Bytes,
    total: u64,
    name: Option<&str>,
    orig_url: &str,
    dir: &str,
    table: &Arc<Mutex<TaskTable>>,
    idx: usize,
    log: &LogFn,
) -> Result<u64, String> {
    let full = target_path_named_or_url(dir, orig_url, name)?;
    let fname = full
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let tmp = full.with_file_name(format!(".{fname}.gitport-part"));
    let mut cleanup = TempCleanup {
        path: tmp.clone(),
        armed: true,
    };
    let mut file = std::fs::File::create(&tmp).map_err(|e| format!("建档失败: {e}"))?;
    let mut written = head.len() as u64;
    {
        let mut t = table.lock().unwrap();
        if t.cancel {
            return Err("取消".to_string());
        }
        t.sources[idx].done += written;
        if let Some(c) = t.sources[idx].chans.first_mut() {
            c.in_flight = total.saturating_sub(written);
        }
    }
    file.write_all(&head)
        .map_err(|e| format!("写首片失败: {e}"))?;
    TOTAL_DONE.store(written, Ordering::Relaxed);
    loop {
        if table.lock().unwrap().cancel {
            return Err("取消".to_string());
        }
        let frame = match tokio::time::timeout(FRAME_BUDGET, body.frame()).await {
            Ok(Some(Ok(f))) => f,
            Ok(Some(Err(e))) => return Err(format!("流式读流失败: {e}")),
            Ok(None) => break,
            Err(_) => {
                return Err(format!("流式读帧超时 {}ms", FRAME_BUDGET.as_millis()));
            }
        };
        if let Ok(d) = frame.into_data() {
            if d.is_empty() {
                continue;
            }
            file.write_all(&d).map_err(|e| format!("写盘失败: {e}"))?;
            written += d.len() as u64;
            TOTAL_DONE.store(written, Ordering::Relaxed);
            let mut t = table.lock().unwrap();
            t.sources[idx].done += d.len() as u64;
            if let Some(c) = t.sources[idx].chans.first_mut() {
                c.in_flight = total.saturating_sub(written);
            }
        }
    }
    if total > 0 && written != total {
        return Err(format!(
            "流式长度不符: 实收 {written}B != 服务器总长 {total}B"
        ));
    }
    file.flush().map_err(|e| format!("刷盘失败: {e}"))?;
    drop(file);
    std::fs::rename(&tmp, &full).map_err(|e| format!("改名失败: {e}"))?;
    cleanup.armed = false;
    (log)(&format!("[下载器] 完成: {} ({written}B)", full.display()));
    Ok(written)
}

enum SpanErr {
    /// 断流/写盘/超时：本片失败退出（不重拨、不退还）。
    Net(String),
}

/// 在来源的常驻通道上跑一片：待机连接复用优先（零 T1），复用失败降级新拨；
/// 逐帧顺序写盘，meter 时间轴全程记录，片完回写 T2/速度档案。
async fn download_span(
    conn: &mut Option<upstream::H1Sender>,
    url: &mut String,
    start: u64,
    end: u64,
    table: &Arc<Mutex<TaskTable>>,
    idx: usize,
    chan_id: u64,
    log: &LogFn,
) -> Result<f64, SpanErr> {
    let (mut file, have) =
        cache::open_part_append(start).map_err(|e| SpanErr::Net(format!("开分片失败: {e}")))?;
    let mut written = have;
    if start + written >= span_end(table, start) {
        return Ok(0.0);
    }
    // 万金油线程：发 → 对方让找别人就记新址、弃旧连接、新拨再发（上限 MAX_HOPS 防环）；
    // 镜像 200 直出不触发分支，零开销。跟跳与探测同款。
    // 连接策略：常驻通道待机复用优先（零 T1）；复用失败（服务端已回收）降级新拨；跳转换 host 必弃。
    let mut url = url.to_string();
    let meter_label = table.lock().unwrap().sources[idx].label.clone();
    let (resp, meter) = 'ok: {
        let m;
        for _ in 0..MAX_HOPS {
            let cur = meter::open(&meter_label); // 每条腿开表；跳转腿零采样即弃
            {
                let mut t = table.lock().unwrap();
                if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                    c.last_meter = Some(cur.id);
                }
            }
            let end_now = span_end(table, start); // 每跳重读:切尾缩段可见
            let r = match conn.as_mut() {
                Some(s) => {
                    let req = range_req(&url, start + written, end_now)
                        .map_err(|e| SpanErr::Net(format!("请求构造失败: {e}")))?;
                    match upstream::h1_send_on(s, req, HEAD_BUDGET).await {
                        Ok(r) => r,
                        Err(_) => {
                            // 待机连接已死（服务端回收）：弃之新拨，只降级一次
                            (log)(&format!("[片路] 待机连接失效, 新拨重发"));
                            *conn = None;
                            let (dialed, _) = dial_h1(&host_of(&url), log)
                                .await
                                .map_err(|e| SpanErr::Net(format!("建连失败: {e}")))?;
                            let mut s = upstream::h1_connect(dialed)
                                .await
                                .map_err(|e| SpanErr::Net(format!("h1 握手失败: {e}")))?;
                            let req = range_req(&url, start + written, end_now)
                                .map_err(|e| SpanErr::Net(format!("请求构造失败: {e}")))?;
                            upstream::h1_send_on(&mut s, req, HEAD_BUDGET)
                                .await
                                .map_err(|e| SpanErr::Net(format!("取响应头失败: {e}")))?
                        }
                    }
                }
                None => {
                    let (dialed, _) = dial_h1(&host_of(&url), log)
                        .await
                        .map_err(|e| SpanErr::Net(format!("建连失败: {e}")))?;
                    let mut s = upstream::h1_connect(dialed)
                        .await
                        .map_err(|e| SpanErr::Net(format!("h1 握手失败: {e}")))?;
                    let req = range_req(&url, start + written, end_now)
                        .map_err(|e| SpanErr::Net(format!("请求构造失败: {e}")))?;
                    upstream::h1_send_on(&mut s, req, HEAD_BUDGET)
                        .await
                        .map_err(|e| SpanErr::Net(format!("取响应头失败: {e}")))?
                }
            };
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
                *conn = None; // 换 host：旧连接必弃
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
    let mut natural_eof = false;
    loop {
        // 每帧:重读片尾（切尾缩段实时可见）+ 取消 + 本通道是否仍在。
        // 注意:此处外层若持表锁,片尾必须内联读取——span_end 会再次 lock,std 锁不可重入。
        let (end_now, cancelled, alive) = {
            let t = table.lock().unwrap();
            let e = t
                .spans
                .iter()
                .find(|s| s.start == start)
                .map(|s| s.end)
                .unwrap_or(start + written);
            (e, t.cancel, chan_alive(&t, idx, chan_id))
        };
        if cancelled {
            return Err(SpanErr::Net("取消".to_string()));
        }
        if !alive {
            return Err(SpanErr::Net("通道已下架".to_string()));
        }
        if written >= end_now - start {
            break; // 被切尾：保留字节读满 → 断连（通道死），尾巴已回队
        }
        // 自适应预算：爬坡期（首帧未到）按 TTFB_BUDGET 快速下架滞留者；传输期按节奏自校准。
        let budget = if meter.has_samples() {
            meter.read_budget(READ_GAP_K, READ_GAP_FLOOR, FRAME_BUDGET)
        } else {
            TTFB_BUDGET
        };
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
                let n = (d.len() as u64).min(end_now - start - written) as usize;
                // 持表锁校验通道仍在再写盘：来源死刑清空通道后，旧通道绝不继续写已被回队的片。
                {
                    let mut t = table.lock().unwrap();
                    if !chan_alive(&t, idx, chan_id) {
                        return Err(SpanErr::Net("通道已下架".to_string()));
                    }
                    file.write_all(&d[..n])
                        .map_err(|e| SpanErr::Net(format!("写盘失败: {e}")))?;
                    t.sources[idx].done += n as u64;
                    if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                        c.in_flight = end_now.saturating_sub(start + written + n as u64); // 在途字节：事件写
                    }
                }
                meter.record(d.len() as u64); // 数据包到达：大小+时刻入轴
                written += n as u64;
                TOTAL_DONE.fetch_add(n as u64, Ordering::Relaxed);
            }
            Ok(Some(Err(e))) => return Err(SpanErr::Net(format!("流错误: {e}"))),
            Ok(None) => {
                natural_eof = true;
                if written >= end_now - start {
                    break;
                }
                return Err(SpanErr::Net("流提前结束".to_string()));
            }
            Err(_) => {
                // 火警：静默超预算 = 异常定案。meter 烙警报+封板；片回队统一在调用方（单点，防二次回队抢别人的片）。
                let reason = format!("静默超预算 {}ms", budget.as_millis());
                meter.fire_alarm(&reason);
                meter.seal();
                (log)(&format!("[警报] 通道#{} {meter_label} {reason}", meter.id));
                return Err(SpanErr::Net(reason));
            }
        }
        if written >= end_now - start {
            break;
        }
    }
    // 被切尾的片:响应体中途弃读,连接已死——通道不再复用,下次新拨。
    if !natural_eof {
        *conn = None;
    }
    let _ = file.flush();
    meter.seal();
    // 事件写档案：T2 爬坡 + 鲁棒速度（近期片中位速率，离群剔除后取中位）；在途清零。
    let mut speed_out = 0.0;
    {
        let mut t = table.lock().unwrap();
        let src = &mut t.sources[idx];
        if let Some(first_ms) = meter.first_frame_ms() {
            src.t2_ms = first_ms;
        }
        let (med, _) = meter.robust_rate();
        if med > 0.0 {
            src.rates.push(med);
            if src.rates.len() > 3 {
                src.rates.remove(0);
            }
            let mut rs = src.rates.clone();
            rs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            src.speed = rs[rs.len() / 2];
            speed_out = src.speed;
        }
        if let Some(c) = chan_mut(&mut t, idx, chan_id) {
            c.in_flight = 0;
        }
    }
    Ok(speed_out)
}

enum PhaseA {
    Probe,
    Wait,
    Go,
}

/// 一个来源的完整生命周期：拨独占连接 → 抢探大小 → 领唯一一片下到底（或 200 时独自流式写到底）。
async fn source_worker(
    idx: usize,
    label0: String,
    kind: SourceKind,
    save_dir: String,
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

    let original_url = kind.initial_url();
    let mut url = original_url.clone();
    let host = host_of(&url);
    let t1 = Instant::now();
    let (conn, endpoint) = match dial_h1(&host, &log).await {
        Ok((d, ep)) => (d, ep),
        Err(e) => {
            (log)(&format!("[建连] {label0} ❌ {e}"));
            return;
        }
    };
    let t1_ms = t1.elapsed().as_millis() as u64;
    (log)(&format!("[建连] {label0} ✅h1 {endpoint}"));
    let label = if label0 == "直连" {
        format!("直连 {endpoint}")
    } else {
        label0
    };
    // 建连连接升级为可复用 h1 句柄（探测与首片共用；片完待机不销毁）。
    let mut conn = match upstream::h1_connect(conn).await {
        Ok(s) => Some(s),
        Err(e) => {
            (log)(&format!("[建连] {label} ❌ {e}"));
            return;
        }
    };
    let my_chan_id;
    {
        let mut t = table.lock().unwrap();
        if t.streaming {
            return; // 别的来源已切流式：本线程自毁
        }
        let chan_id = CHAN_SEQ.fetch_add(1, Ordering::Relaxed);
        t.sources[idx].label = label.clone();
        t.sources[idx].alive = true;
        t.sources[idx].t1_ms = t1_ms;
        t.sources[idx].chans.push(ChanStat {
            id: chan_id,
            state: ChanState::Idle,
            in_flight: 0,
            assigned: None,
            cur_span: None,
            last_meter: None,
        });
        t.built_count += 1; // 建连成功，登记为现成通道
        my_chan_id = chan_id;
    }

    // 阶段 A：查表抢探大小——领到就探（互斥独占），领不到就等 total 定案。
    loop {
        let act = {
            let t = table.lock().unwrap();
            if t.cancel || t.streaming {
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
                    if t.streaming {
                        false
                    } else if !t.probe_claimed {
                        t.probe_claimed = true;
                        true
                    } else {
                        false
                    }
                };
                if !claimed {
                    if table.lock().unwrap().streaming {
                        return;
                    }
                    continue;
                }
                match probe_size(&mut conn, &mut url, &log).await {
                    Ok(ProbeOutcome::Segmented { total, name }) => {
                        // 只记结果与文件名；分片由主循环在"建连全结束"后按通道数切。
                        let mut t = table.lock().unwrap();
                        t.total = Some(total);
                        t.name = name;
                        (log)(&format!(
                            "[来源] {label} 探得 total={total}B (首包已落盘)"
                        ));
                        break;
                    }
                    Ok(ProbeOutcome::Stream {
                        body,
                        head,
                        total,
                        name,
                    }) => {
                        {
                            let mut t = table.lock().unwrap();
                            t.streaming = true;
                            if total > 0 {
                                t.total = Some(total);
                            }
                            t.name = name.clone();
                            for s in &t.sources {
                                s.waker.notify_waiters(); // 唤其他来源通道任务自毁
                            }
                        }
                        (log)(&format!(
                            "[探路] {label} 不支持 Range (200), 切换流式单源下载 (总长 {})",
                            if total > 0 {
                                format!("{total}B")
                            } else {
                                "未知".to_string()
                            }
                        ));
                        let outcome = stream_to_file(
                            body,
                            head,
                            total,
                            name.as_deref(),
                            &original_url,
                            &save_dir,
                            &table,
                            idx,
                            &log,
                        )
                        .await;
                        if let Err(ref e) = outcome {
                            (log)(&format!("[来源] {label} 流式下载失败: {e}"));
                        }
                        let mut t = table.lock().unwrap();
                        match outcome {
                            Ok(n) => t.stream_written = n,
                            Err(e) => t.stream_error = Some(e),
                        }
                        t.stream_done = true;
                        t.bell.notify_waiters();
                        return;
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
            (t.spans_ready, t.cancel || t.streaming)
        };
        if ready.0 || ready.1 {
            break;
        }
        tokio::time::sleep(POLL).await;
    }
    {
        let t = table.lock().unwrap();
        if t.cancel || t.streaming {
            return; // 取消或已切流式：本线程自毁
        }
    }

    // 领片/受派循环：起步任务表时代自领均分片；表全领完（派发器时代）后等主流程 ECT 指派。
    // 通道常驻：片完待机不销毁，只有 meter 警报/来源下架/取消才退出。
    serve_channel(idx, my_chan_id, url, conn, table.clone(), label, log.clone()).await;
}

/// 通道常驻领片/受派循环：自己按通道号认领预派片（起步时代自领均分片）；
/// 片完待机等下一次指派；通道被摘/来源下架/取消/流式即退出。
async fn serve_channel(
    idx: usize,
    chan_id: u64,
    mut url: String,
    mut conn: Option<upstream::H1Sender>,
    table: Arc<Mutex<TaskTable>>,
    label: String,
    log: LogFn,
) {
    loop {
        let got = {
            let mut t = table.lock().unwrap();
            if t.cancel || t.streaming {
                return;
            }
            if !t
                .sources
                .get(idx)
                .map(|s| s.chans.iter().any(|c| c.id == chan_id))
                .unwrap_or(false)
            {
                return; // 来源下架/通道被摘
            }
            let assigned = {
                let Some(c) = chan_mut(&mut t, idx, chan_id) else {
                    return;
                };
                c.assigned.take()
            };
            if let Some((s, e)) = assigned {
                if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                    c.state = ChanState::Busy;
                    c.cur_span = Some(s);
                }
                Some((s, e))
            } else if !t.dispatch_era {
                // 起步任务表时代：自领均分片；领完若表空，表使命结束（结构上不可回头）
                match t.spans.iter().position(|s| s.state == SpanState::Free) {
                    Some(pi) => {
                        t.spans[pi].state = SpanState::Busy;
                        let se = (t.spans[pi].start, t.spans[pi].end);
                        if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                            c.state = ChanState::Busy;
                            c.cur_span = Some(se.0);
                        }
                        if !t.spans.iter().any(|s| s.state == SpanState::Free) {
                            t.dispatch_era = true;
                        }
                        Some(se)
                    }
                    None => None,
                }
            } else {
                None
            }
        };
        let Some((start, end)) = got else {
            // 无片：等派发器指派（waker/5s 兜底重查防竞态）；完成/失败由主循环 abort。
            let waker = table.lock().unwrap().sources[idx].waker.clone();
            tokio::select! {
                _ = waker.notified() => continue,
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
            }
        };
        match download_span(
            &mut conn,
            &mut url,
            start,
            end,
            &table,
            idx,
            chan_id,
            &log,
        )
        .await
        {
            Ok(_speed) => {
                let mut t = table.lock().unwrap();
                if chan_mut(&mut t, idx, chan_id).is_none() {
                    return; // 下载途中来源被判死：片已由死刑回队，不再碰它
                }
                if let Some(s) = t.spans.iter_mut().find(|s| s.start == start) {
                    if s.state == SpanState::Busy {
                        s.state = SpanState::Done;
                    }
                }
                if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                    c.state = ChanState::Idle;
                    c.in_flight = 0;
                    c.cur_span = None;
                }
                (log)(&format!(
                    "[来源] {label} 通道#{chan_id} 片完成 [{start}, {end})"
                ));
                t.bell.notify_waiters();
            }
            Err(SpanErr::Net(e)) => {
                let killed = {
                    let mut t = table.lock().unwrap();
                    let chan_alive = t
                        .sources
                        .get(idx)
                        .map(|s| s.chans.iter().any(|c| c.id == chan_id))
                        .unwrap_or(false);
                    if t.cancel || t.streaming || t.sources[idx].dying || !chan_alive {
                        None
                    } else {
                        kill_source(&mut t, idx)
                    }
                };
                if let Some(n) = killed {
                    (log)(&format!(
                        "[来源] {label} 通道#{chan_id} 片中断: {e}, 来源下架, {n} 片回队"
                    ));
                }
                return;
            }
        }
    }
}

/// 派发器新建的扩容通道：独立拨号拿到自己的 h1 连接，进入常驻领片/受派循环。
async fn channel_worker(
    idx: usize,
    chan_id: u64,
    table: Arc<Mutex<TaskTable>>,
    log: LogFn,
) {
    struct ChannelGuard {
        table: Arc<Mutex<TaskTable>>,
        idx: usize,
        chan_id: u64,
    }
    impl Drop for ChannelGuard {
        fn drop(&mut self) {
            let mut t = self.table.lock().unwrap();
            if let Some(src) = t.sources.get_mut(self.idx) {
                src.chans.retain(|c| c.id != self.chan_id);
            }
            t.bell.notify_waiters();
        }
    }
    let _guard = ChannelGuard {
        table: table.clone(),
        idx,
        chan_id,
    };
    let (base_url, label) = {
        let t = table.lock().unwrap();
        match t.sources.get(idx) {
            Some(s) if s.chans.iter().any(|c| c.id == chan_id) => {
                (s.base_url.clone(), s.label.clone())
            }
            _ => return,
        }
    };
    let t1 = Instant::now();
    let (dialed, endpoint) = match dial_h1(&host_of(&base_url), &log).await {
        Ok(x) => x,
        Err(e) => {
            let se = {
                let mut t = table.lock().unwrap();
                requeue_assigned(&mut t, idx, chan_id)
            };
            if let Some((s, e2)) = se {
                (log)(&format!(
                    "[扩容] 通道#{chan_id} {label} ❌ {e}, 摘除通道, 片 [{s}, {e2}) 回队"
                ));
            }
            return;
        }
    };
    let alive = {
        let t = table.lock().unwrap();
        !t.cancel
            && !t.streaming
            && t.sources
                .get(idx)
                .map(|s| s.chans.iter().any(|c| c.id == chan_id))
                .unwrap_or(false)
    };
    if !alive {
        return; // 拨号期间来源已判死/取消：片已回队或任务结束
    }
    let conn = match upstream::h1_connect(dialed).await {
        Ok(s) => s,
        Err(e) => {
            let se = {
                let mut t = table.lock().unwrap();
                requeue_assigned(&mut t, idx, chan_id)
            };
            if let Some((s, e2)) = se {
                (log)(&format!(
                    "[扩容] 通道#{chan_id} {label} ❌ h1 {e}, 摘除通道, 片 [{s}, {e2}) 回队"
                ));
            }
            return;
        }
    };
    let t1_ms = t1.elapsed().as_millis() as u64;
    {
        let mut t = table.lock().unwrap();
        if t.cancel || t.streaming {
            return;
        }
        if !t
            .sources
            .get(idx)
            .map(|s| s.chans.iter().any(|c| c.id == chan_id))
            .unwrap_or(false)
        {
            return;
        }
        t.sources[idx].t1_ms = t1_ms;
        if let Some(c) = chan_mut(&mut t, idx, chan_id) {
            c.state = ChanState::Idle;
        }
    }
    (log)(&format!(
        "[扩容] 通道#{chan_id} {label} ✅h1 {endpoint}"
    ));
    serve_channel(idx, chan_id, base_url, Some(conn), table.clone(), label, log).await;
}

/// run() 存活期间挂着所有任务（来源探路 + 扩容通道），返回即 abort，不留后台。
struct WorkerGuard(Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let handles = self.0.lock().unwrap();
        for h in handles.iter() {
            h.abort();
        }
    }
}

/// 派发器（主流程）：每个待派片，对每个活通道按三式 ECT 取全局最小者指派。
/// ect(空闲) = 片字节÷速度 + T2；ect(忙碌) = (片字节+在途)÷速度 + T2；
/// ect(新建) = 片字节÷速度 + T1 + T2 —— 中标即登记新通道并返回待启动清单，由主循环起独立任务拨号。
/// 硬帽：全任务通道数 ≤ MAX_K。表时代（起步均分）不插手；速度未知（首片未完）的来源不参选。
fn dispatch_free(table: &Arc<Mutex<TaskTable>>, log: &LogFn) -> Vec<(usize, u64)> {
    let mut spawns = Vec::new();
    let mut t = table.lock().unwrap();
    if !t.dispatch_era {
        return spawns;
    }
    let mut total_chans: usize = t.sources.iter().map(|s| s.chans.len()).sum();
    loop {
        let Some(si) = t.spans.iter().position(|s| s.state == SpanState::Free) else {
            break;
        };
        let piece = t.spans[si].end - t.spans[si].start;
        enum Cand {
            Chan(usize, usize),
            New(usize),
        }
        let mut best: Option<(f64, Cand)> = None;
        for (i, src) in t.sources.iter().enumerate() {
            if !src.alive || src.dying || src.speed <= 0.0 {
                continue; // 出局 / 死刑待收拾 / 速度未知（首片未完）
            }
            let dialing = src.chans.iter().any(|c| c.state == ChanState::Dial);
            for (ci, c) in src.chans.iter().enumerate() {
                if c.assigned.is_some() {
                    continue; // 已有排队片：一条通道最多排一个
                }
                let ect = match c.state {
                    ChanState::Idle => piece as f64 / src.speed + src.t2_ms as f64,
                    ChanState::Busy => {
                        (piece as f64 + c.in_flight as f64) / src.speed + src.t2_ms as f64
                    }
                    ChanState::Dial => continue,
                };
                if best.as_ref().map_or(true, |(e, _)| ect < *e) {
                    best = Some((ect, Cand::Chan(i, ci)));
                }
            }
            // 新建候选：该来源没有在建通道时才参选（防同源无限堆通道）；全局硬帽 MAX_K。
            if !dialing && total_chans < MAX_K {
                let ect = piece as f64 / src.speed + (src.t1_ms + src.t2_ms) as f64;
                if best.as_ref().map_or(true, |(e, _)| ect < *e) {
                    best = Some((ect, Cand::New(i)));
                }
            }
        }
        match best {
            Some((_, Cand::Chan(i, ci))) => {
                t.spans[si].state = SpanState::Busy;
                let (s, e) = (t.spans[si].start, t.spans[si].end);
                {
                    let c = &mut t.sources[i].chans[ci];
                    c.state = ChanState::Busy;
                    c.assigned = Some((s, e));
                }
                t.sources[i].waker.notify_waiters();
                (log)(&format!(
                    "[派发] 片 [{s}, {e}) → {} 通道#{}",
                    t.sources[i].label, t.sources[i].chans[ci].id
                ));
            }
            Some((_, Cand::New(i))) => {
                t.spans[si].state = SpanState::Busy;
                let (s, e) = (t.spans[si].start, t.spans[si].end);
                let id = CHAN_SEQ.fetch_add(1, Ordering::Relaxed);
                t.sources[i].chans.push(ChanStat {
                    id,
                    state: ChanState::Dial,
                    in_flight: piece,
                    assigned: Some((s, e)),
                    cur_span: None,
                    last_meter: None,
                });
                total_chans += 1;
                spawns.push((i, id));
                (log)(&format!(
                    "[扩容] 片 [{s}, {e}) 新建通道#{} → {}",
                    id, t.sources[i].label
                ));
            }
            None => break,
        }
    }
    spawns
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
    if probe::has_token(url) {
        (log)("[下载器] 链接带 token, 只走直连");
    }
    {
        let mut t = table.lock().unwrap();
        t.sources = sources
            .iter()
            .map(|(label, kind)| SourceStat {
                label: label.clone(),
                base_url: kind.initial_url(),
                done: 0,
                alive: false,
                t1_ms: 0,
                t2_ms: 0,
                speed: 0.0,
                rates: Vec::new(),
                chans: Vec::new(),
                dying: false,
                waker: Arc::new(tokio::sync::Notify::new()),
            })
            .collect();
        // spawn 前先按来源数登记，避免主循环首拍 worker 还没建连就误判全灭。
        t.alive_workers = sources.len();
    }
    set_status(|s| {
        s.stage = "探测大小".to_string();
        s.channels = Vec::new(); // 面板只显示在建通道：建连 ✅ 后由主循环逐拍填充
    });

    let handles = Arc::new(Mutex::new(Vec::new()));
    let _guard = WorkerGuard(handles.clone());
    for (idx, (label, kind)) in sources.into_iter().enumerate() {
        let t = table.clone();
        let log = log.clone();
        let save_dir = path.to_string();
        let h = tokio::spawn(async move {
            source_worker(idx, label, kind, save_dir, t, log).await;
        });
        handles.lock().unwrap().push(h);
    }

    // 主流程（含派发器）：事件驱动——片回队/来源状态变化敲钟即醒派片；200ms 一拍只管面板与收尾判定。
    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_done = 0u64;
    let mut no_progress = 0u32;
    loop {
        let bell = table.lock().unwrap().bell.clone();
        tokio::select! {
            _ = ticker.tick() => {}
            _ = bell.notified() => {}
        }
        if cancelled() {
            table.lock().unwrap().cancel = true;
            let _ = std::fs::remove_dir_all(cache::cache_dir());
            set_status(|s| {
                s.running = false;
                s.stage = "已取消".to_string();
            });
            return Ok(());
        }
        let streaming = table.lock().unwrap().streaming;
        if !streaming {
            // total 定案 + 所有能建连的通道都建完 → 按现成通道数平均分，切一次。
            {
                let mut t = table.lock().unwrap();
                if !t.streaming
                    && !t.spans_ready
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
            // 派发器（主流程）：表时代结束（起步片全领完）后，把回队/待派片按 ECT 派给最优来源。
            let spawns = dispatch_free(&table, &log);
            for (idx, chan_id) in spawns {
                let t = table.clone();
                let log = log.clone();
                let h = tokio::spawn(async move {
                    channel_worker(idx, chan_id, t, log).await;
                });
                handles.lock().unwrap().push(h);
            }
        }
        let (stream_done, stream_error, stream_written, all_done, alive, total) = {
            let t = table.lock().unwrap();
            (
                t.stream_done,
                t.stream_error.clone(),
                t.stream_written,
                t.all_done(),
                t.alive_workers,
                t.total.unwrap_or(0),
            )
        };
        let done = TOTAL_DONE.load(Ordering::Relaxed);
        set_status(|s| {
            s.total = total;
            s.done = done;
            if total > 0 {
                s.percent = done as f64 / total as f64 * 100.0;
            }
            s.stage = if streaming || total > 0 { "下载中" } else { "探测大小" }.to_string();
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
        if streaming {
            if stream_done {
                let _ = std::fs::remove_dir_all(cache::cache_dir());
                if let Some(e) = stream_error {
                    return Err(e);
                }
                set_status(|s| {
                    s.running = false;
                    s.stage = "完成".to_string();
                    s.done = stream_written;
                    s.total = if total > 0 { total } else { stream_written };
                    s.percent = 100.0;
                    for c in s.channels.iter_mut() {
                        c.alive = false;
                    }
                });
                return Ok(());
            }
        } else if all_done {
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
