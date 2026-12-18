//! 多来源分段编排：每个来源一个协调线程，拨号探路后把连接交给第 0 条常驻通道子任务；
//! 协调线程只经营本来源通道：收派发器指令（新建通道 / 转发给已有通道）、收通道子任务退出、
//! 失败时统一收回区间回队。派发器只算 ECT、从待派区间队列弹一个区间、往来源指令通道发通知。
//! 通道子任务只有「一条常驻 h1 连接 + 一个任务接收口」，片完待机复用；共享任务表传递 total 与速度档案。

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

/// 字节区间 (起点, 终点)；带着完整起止一路走，回队原样推回。
type Span = (u64, u64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChanState {
    /// 来源协调线程待拨（派发器选中新建）。
    Dial,
    /// 待机：连接健在，等任务。
    Idle,
    /// 在途：正在跑片。
    Busy,
}

/// 通道档案（派发器只读；来源协调线程建删；通道子任务写运行时字段）。
struct ChanStat {
    /// 全局通道号。
    id: u64,
    state: ChanState,
    /// 在途字节（当前片剩余，帧循环事件写）。
    in_flight: u64,
    /// 本通道手上的完整区间（当前在下的 + 排队待下），来源下架时原样回队。
    spans: Vec<Span>,
}

/// 派发器 → 来源协调线程的指令。
struct DispatchMsg {
    span: Span,
    target: DispatchTarget,
}

enum DispatchTarget {
    NewChannel,
    Channel(u64),
}

/// 通道子任务退出结果。
enum ChanExit {
    DialFailed(String),
    DownloadFailed(String),
    Stopped,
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
    /// 来源死刑信号（任一通道警报触发，协调线程收拾后自毁）。
    dying: bool,
    /// 派发器 → 本来源协调线程的指令通道。
    tx: tokio::sync::mpsc::UnboundedSender<DispatchMsg>,
}

struct TaskTable {
    /// 探大小任务是否已被领（互斥独占，一条记录一人领）。
    probe_claimed: bool,
    /// 探大小定案的总长（None = 没定案）。
    total: Option<u64>,
    /// 服务器给的文件名。
    name: Option<String>,
    /// 探路首包已写入 part(0) 的字节数（切初始区间时首片要盖住这段）。
    head_len: u64,
    /// 待派区间队列：调出即从队列消失，失败原样推回。
    pending: std::collections::VecDeque<Span>,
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
    /// 警报钟：来源下架、片回队时敲响，主流程派发器醒来派片。
    /// Arc 化：锁内克隆出句柄再挂起等待，避免 std 锁守卫跨 await（!Send）。
    bell: Arc<tokio::sync::Notify>,
    /// 起步片领完 = true：表使命结束，后续片归派发器（结构上不可回到表时代）。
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
            head_len: 0,
            pending: std::collections::VecDeque::new(),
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

/// 来源下架收口（锁内）：该来源所有通道手上的区间 + 额外未处理通知区间原样推回待派队列，
/// 清空通道并标死；返回本次回队片数。
fn requeue_source(t: &mut TaskTable, idx: usize, extra: Vec<Span>) -> usize {
    let taken: Vec<Span> = {
        let Some(src) = t.sources.get_mut(idx) else {
            return 0;
        };
        src.dying = true;
        src.chans.drain(..).flat_map(|c| c.spans).collect()
    };
    let mut n = 0usize;
    for r in taken.into_iter().chain(extra) {
        t.pending.push_back(r);
        n += 1;
    }
    n
}

/// 按通道数平均分：n 个通道切 n 片，首尾相接、末片恰吃到 total；丢弃空区间。
#[cfg(test)]
fn plan_spans(total: u64, channels: usize) -> Vec<Span> {
    plan_spans_with_head(total, channels, 0)
}

/// 同均分，但首片必须盖住探路已落盘的 [0, head)：首片从 0 起，余下字节按通道数均分。
fn plan_spans_with_head(total: u64, channels: usize, head: u64) -> Vec<Span> {
    let head = head.min(total);
    if head == total {
        return if total == 0 {
            Vec::new()
        } else {
            vec![(0, total)]
        };
    }
    let n = channels.max(1);
    let chunk = (total - head).div_ceil(n as u64).max(1);
    let first_end = (head + chunk).min(total);
    let mut out = vec![(0, first_end)];
    let mut s = first_end;
    while s < total {
        let e = (s + chunk).min(total);
        out.push((s, e));
        s = e;
    }
    out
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

/// 探路结果：206 分段（total 必知）/ 200 流式（total=0 表示总长未知，保留响应体接着写）。
enum ProbeOutcome {
    Segmented {
        total: u64,
        name: Option<String>,
        head_len: u64,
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
                let head_len = head.len().min(total as usize);
                {
                    let (mut f, _) = cache::open_part_append(0)
                        .map_err(|e| format!("首包落盘失败: {e}"))?;
                    f.write_all(&head[..head_len])
                        .map_err(|e| format!("首包写盘失败: {e}"))?;
                    TOTAL_DONE.fetch_add(head_len as u64, Ordering::Relaxed);
                    (log)(&format!("[探路] 首包 {head_len}B 已落盘"));
                }
                return Ok(ProbeOutcome::Segmented {
                    total,
                    name,
                    head_len: head_len as u64,
                });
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
    if start + written >= end {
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
            let r = match conn.as_mut() {
                Some(s) => {
                    let req = range_req(&url, start + written, end)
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
                            let req = range_req(&url, start + written, end)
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
                    let req = range_req(&url, start + written, end)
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
        // 每帧:取消 + 本通道是否仍在（区间固定，终点直接用传入的 end）。
        let (cancelled, alive) = {
            let t = table.lock().unwrap();
            (t.cancel, chan_alive(&t, idx, chan_id))
        };
        if cancelled {
            return Err(SpanErr::Net("取消".to_string()));
        }
        if !alive {
            return Err(SpanErr::Net("通道已下架".to_string()));
        }
        if written >= end - start {
            break;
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
                let n = (d.len() as u64).min(end - start - written) as usize;
                // 持表锁校验通道仍在再写盘：来源下架清空通道后，旧通道绝不继续写已被回队的片。
                {
                    let mut t = table.lock().unwrap();
                    if !chan_alive(&t, idx, chan_id) {
                        return Err(SpanErr::Net("通道已下架".to_string()));
                    }
                    file.write_all(&d[..n])
                        .map_err(|e| SpanErr::Net(format!("写盘失败: {e}")))?;
                    t.sources[idx].done += n as u64;
                    if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                        c.in_flight = end.saturating_sub(start + written + n as u64); // 在途字节：事件写
                    }
                }
                meter.record(d.len() as u64); // 数据包到达：大小+时刻入轴
                written += n as u64;
                TOTAL_DONE.fetch_add(n as u64, Ordering::Relaxed);
            }
            Ok(Some(Err(e))) => return Err(SpanErr::Net(format!("流错误: {e}"))),
            Ok(None) => {
                natural_eof = true;
                if written >= end - start {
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
        if written >= end - start {
            break;
        }
    }
    // 未自然读到体尽：响应体中途弃读，连接已死——通道不再复用，下次新拨。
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

/// 来源协调线程：拨号 → 抢探大小 → 206 后把连接交给第 0 条通道子任务，自己只管本来源通道：
/// 收派发器通知（新建通道 / 转发给已有通道）、收通道子任务退出结果、失败时统一收口回队。
async fn source_worker(
    idx: usize,
    label0: String,
    kind: SourceKind,
    save_dir: String,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<DispatchMsg>,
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
    // 建连连接升级为可复用 h1 句柄（探测与第 0 条通道共用）。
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
            spans: Vec::new(),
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
                    Ok(ProbeOutcome::Segmented {
                        total,
                        name,
                        head_len,
                    }) => {
                        // 只记结果与文件名；分片由主循环在"建连全结束"后按通道数切。
                        let mut t = table.lock().unwrap();
                        t.total = Some(total);
                        t.name = name;
                        t.head_len = head_len;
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

    // 等分片就绪：建连全部结束 + total 定案，主循环按通道数切好进待派队列。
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

    // 起步分布：从待派队列弹一个区间给第 0 条通道子任务；全部弹完即进入派发时代。
    let initial_span = {
        let mut t = table.lock().unwrap();
        let r = t.pending.pop_front();
        if let Some(span) = r {
            if let Some(c) = chan_mut(&mut t, idx, my_chan_id) {
                c.spans.push(span);
            }
        }
        if t.pending.is_empty() {
            t.dispatch_era = true;
        }
        r
    };

    // 本来源协调线程持有全部通道子任务与其任务发送口。
    let mut js: tokio::task::JoinSet<(u64, ChanExit)> = tokio::task::JoinSet::new();
    let (tx0, rx0) = tokio::sync::mpsc::unbounded_channel::<Span>();
    let mut channels: Vec<(u64, tokio::sync::mpsc::UnboundedSender<Span>)> =
        vec![(my_chan_id, tx0.clone())];
    js.spawn(channel_task(
        idx,
        my_chan_id,
        conn,
        url,
        rx0,
        table.clone(),
        label.clone(),
        log.clone(),
    ));
    if let Some(span) = initial_span {
        if tx0.send(span).is_err() {
            let mut t = table.lock().unwrap();
            let spans = chan_mut(&mut t, idx, my_chan_id)
                .map(|c| std::mem::take(&mut c.spans))
                .unwrap_or_default();
            for r in spans {
                t.pending.push_back(r);
            }
            t.bell.notify_waiters();
        }
    }

    enum SrcEv {
        Msg(DispatchMsg),
        Exit(Result<(u64, ChanExit), tokio::task::JoinError>),
        Tick,
    }
    loop {
        let ev = if js.is_empty() {
            tokio::select! {
                m = rx.recv() => match m { Some(m) => SrcEv::Msg(m), None => break },
                _ = tokio::time::sleep(Duration::from_millis(200)) => SrcEv::Tick,
            }
        } else {
            tokio::select! {
                m = rx.recv() => match m { Some(m) => SrcEv::Msg(m), None => break },
                r = js.join_next() => match r { Some(r) => SrcEv::Exit(r), None => SrcEv::Tick },
                _ = tokio::time::sleep(Duration::from_millis(200)) => SrcEv::Tick,
            }
        };
        match ev {
            SrcEv::Msg(m) => {
                match m.target {
                    DispatchTarget::NewChannel => {
                        let base_url = table.lock().unwrap().sources[idx].base_url.clone();
                        let new_id = CHAN_SEQ.fetch_add(1, Ordering::Relaxed);
                        let accepted = {
                            let mut t = table.lock().unwrap();
                            if t.cancel
                                || t.streaming
                                || t.sources[idx].dying
                                || t.sources[idx]
                                    .chans
                                    .iter()
                                    .any(|c| c.state == ChanState::Dial)
                            {
                                t.pending.push_back(m.span);
                                false
                            } else {
                                t.sources[idx].chans.push(ChanStat {
                                    id: new_id,
                                    state: ChanState::Dial,
                                    in_flight: m.span.1.saturating_sub(m.span.0),
                                    spans: vec![m.span],
                                });
                                true
                            }
                        };
                        if accepted {
                            let (tx, crx) = tokio::sync::mpsc::unbounded_channel::<Span>();
                            channels.push((new_id, tx.clone()));
                            js.spawn(channel_task(
                                idx,
                                new_id,
                                None,
                                base_url,
                                crx,
                                table.clone(),
                                label.clone(),
                                log.clone(),
                            ));
                            if tx.send(m.span).is_err() {
                                let mut t = table.lock().unwrap();
                                let spans = chan_mut(&mut t, idx, new_id)
                                    .map(|c| std::mem::take(&mut c.spans))
                                    .unwrap_or_default();
                                t.sources[idx].chans.retain(|c| c.id != new_id);
                                for r in spans {
                                    t.pending.push_back(r);
                                }
                                channels.retain(|(id, _)| *id != new_id);
                            } else {
                                (log)(&format!("[扩容] 通道#{new_id} {label} 拨号中"));
                            }
                        }
                    }
                    DispatchTarget::Channel(chan_id) => {
                        let sender = channels
                            .iter()
                            .find(|(id, _)| *id == chan_id)
                            .map(|(_, tx)| tx.clone());
                        let mut added = false;
                        let mut done = false;
                        if let Some(sender) = sender {
                            added = {
                                let mut t = table.lock().unwrap();
                                if t.cancel || t.streaming || t.sources[idx].dying {
                                    false
                                } else if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                                    if c.state == ChanState::Dial || c.spans.len() >= 2 {
                                        false
                                    } else {
                                        c.spans.push(m.span);
                                        if c.state == ChanState::Idle {
                                            c.state = ChanState::Busy;
                                            c.in_flight = m.span.1.saturating_sub(m.span.0);
                                        }
                                        true
                                    }
                                } else {
                                    false
                                }
                            };
                            if added && sender.send(m.span).is_ok() {
                                done = true;
                            }
                        }
                        if !done {
                            let mut t = table.lock().unwrap();
                            if added {
                                if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                                    c.spans.retain(|r| *r != m.span);
                                }
                            }
                            t.pending.push_back(m.span);
                            t.bell.notify_waiters();
                        }
                    }
                }
                table.lock().unwrap().bell.notify_waiters();
            }
            SrcEv::Exit(Ok((chan_id, exit))) => match exit {
                ChanExit::DialFailed(reason) => {
                    channels.retain(|(id, _)| *id != chan_id);
                    let n = {
                        let mut t = table.lock().unwrap();
                        let spans = chan_mut(&mut t, idx, chan_id)
                            .map(|c| std::mem::take(&mut c.spans))
                            .unwrap_or_default();
                        t.sources[idx].chans.retain(|c| c.id != chan_id);
                        let n = spans.len();
                        for r in spans {
                            t.pending.push_back(r);
                        }
                        t.bell.notify_waiters();
                        n
                    };
                    (log)(&format!(
                        "[扩容] 通道#{chan_id} {label} ❌ {reason}, 摘除通道, {n} 片回队"
                    ));
                }
                ChanExit::DownloadFailed(reason) => {
                    let mut extra = Vec::new();
                    while let Ok(m) = rx.try_recv() {
                        extra.push(m.span);
                    }
                    let n = {
                        let mut t = table.lock().unwrap();
                        let n = requeue_source(&mut t, idx, extra);
                        t.bell.notify_waiters();
                        n
                    };
                    (log)(&format!(
                        "[来源] {label} 通道#{chan_id} 片中断: {reason}, 来源下架, {n} 片回队"
                    ));
                    js.abort_all();
                    return;
                }
                ChanExit::Stopped => {
                    channels.retain(|(id, _)| *id != chan_id);
                    let mut t = table.lock().unwrap();
                    if !(t.cancel || t.streaming || t.sources[idx].dying) {
                        let spans = chan_mut(&mut t, idx, chan_id)
                            .map(|c| std::mem::take(&mut c.spans))
                            .unwrap_or_default();
                        t.sources[idx].chans.retain(|c| c.id != chan_id);
                        if !spans.is_empty() {
                            for r in spans {
                                t.pending.push_back(r);
                            }
                            t.bell.notify_waiters();
                        }
                    }
                }
            },
            SrcEv::Exit(Err(e)) => {
                let mut extra = Vec::new();
                while let Ok(m) = rx.try_recv() {
                    extra.push(m.span);
                }
                let n = {
                    let mut t = table.lock().unwrap();
                    let n = requeue_source(&mut t, idx, extra);
                    t.bell.notify_waiters();
                    n
                };
                (log)(&format!(
                    "[来源] {label} 通道任务异常: {e}, 来源下架, {n} 片回队"
                ));
                js.abort_all();
                return;
            }
            SrcEv::Tick => {
                let stop = {
                    let t = table.lock().unwrap();
                    t.cancel || t.streaming || t.sources[idx].dying
                };
                if stop {
                    break;
                }
            }
        }
    }
    js.abort_all();
}

/// 通道子任务：一条常驻 h1 连接 + 一个任务接收口；从接收口收区间下载，
/// 片完置待机等下一片，消息通道自然排队；失败把结果交回来源协调线程。
async fn channel_task(
    idx: usize,
    chan_id: u64,
    initial_conn: Option<upstream::H1Sender>,
    base_url: String,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<Span>,
    table: Arc<Mutex<TaskTable>>,
    label: String,
    log: LogFn,
) -> (u64, ChanExit) {
    let mut conn = match initial_conn {
        Some(s) => Some(s),
        None => {
            let t1 = Instant::now();
            let (dialed, endpoint) = match dial_h1(&host_of(&base_url), &log).await {
                Ok(x) => x,
                Err(e) => return (chan_id, ChanExit::DialFailed(format!("建连失败: {e}"))),
            };
            let alive = {
                let t = table.lock().unwrap();
                !t.cancel && !t.streaming && chan_alive(&t, idx, chan_id)
            };
            if !alive {
                return (chan_id, ChanExit::Stopped);
            }
            let s = match upstream::h1_connect(dialed).await {
                Ok(s) => s,
                Err(e) => return (chan_id, ChanExit::DialFailed(format!("h1 握手失败: {e}"))),
            };
            let t1_ms = t1.elapsed().as_millis() as u64;
            {
                let mut t = table.lock().unwrap();
                if t.cancel || t.streaming || !chan_alive(&t, idx, chan_id) {
                    return (chan_id, ChanExit::Stopped);
                }
                t.sources[idx].t1_ms = t1_ms;
                if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                    c.state = ChanState::Idle;
                }
            }
            (log)(&format!("[通道] 通道#{chan_id} {label} ✅h1 {endpoint}"));
            Some(s)
        }
    };
    let mut url = base_url;
    loop {
        let span = match rx.recv().await {
            Some(s) => s,
            None => return (chan_id, ChanExit::Stopped),
        };
        let (start, end) = span;
        {
            let mut t = table.lock().unwrap();
            if t.cancel || t.streaming || !chan_alive(&t, idx, chan_id) {
                return (chan_id, ChanExit::Stopped);
            }
            if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                c.state = ChanState::Busy;
                c.in_flight = end.saturating_sub(start);
            }
        }
        match download_span(&mut conn, &mut url, start, end, &table, idx, chan_id, &log).await {
            Ok(_speed) => {
                let mut t = table.lock().unwrap();
                if chan_mut(&mut t, idx, chan_id).is_none() {
                    return (chan_id, ChanExit::Stopped);
                }
                if let Some(c) = chan_mut(&mut t, idx, chan_id) {
                    c.spans.retain(|r| *r != span);
                    c.state = ChanState::Idle;
                    c.in_flight = 0;
                }
                (log)(&format!(
                    "[来源] {label} 通道#{chan_id} 片完成 [{start}, {end})"
                ));
                t.bell.notify_waiters();
            }
            Err(SpanErr::Net(e)) => return (chan_id, ChanExit::DownloadFailed(e)),
        }
    }
}

/// run() 存活期间挂着所有来源协调线程，返回即 abort；各来源的通道子任务随 JoinSet 一起中止。
struct WorkerGuard(Vec<tokio::task::JoinHandle<()>>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// 派发器：只算三式 ECT、从待派队列弹一个区间、往中选来源的指令通道发一条通知。
/// ect(空闲)=片÷速度+T2；ect(忙碌)=(片+在途)÷速度+T2；ect(新建)=片÷速度+T1+T2。
/// 不碰通道列表、不建通道、不起任务；每轮最多发一条通知，来源落账后敲钟再派下一条。
fn dispatch_free(table: &Arc<Mutex<TaskTable>>, log: &LogFn) {
    let mut t = table.lock().unwrap();
    if !t.dispatch_era {
        return;
    }
    let Some(span) = t.pending.front().copied() else {
        return;
    };
    let piece = span.1.saturating_sub(span.0);
    enum Pick {
        Chan(usize, u64),
        New(usize),
    }
    let total_chans: usize = t.sources.iter().map(|s| s.chans.len()).sum();
    let mut best: Option<(f64, Pick)> = None;
    for (i, src) in t.sources.iter().enumerate() {
        if !src.alive || src.dying || src.speed <= 0.0 {
            continue; // 出局 / 死刑待收拾 / 速度未知（首片未完）
        }
        let dialing = src.chans.iter().any(|c| c.state == ChanState::Dial);
        for c in &src.chans {
            let ect = match c.state {
                ChanState::Dial => continue,
                ChanState::Idle => {
                    if !c.spans.is_empty() {
                        continue;
                    }
                    piece as f64 / src.speed + src.t2_ms as f64
                }
                ChanState::Busy => {
                    // 忙碌通道最多排一个队：spans.len()==1 是当前片，队列满则不再派
                    if c.spans.len() != 1 {
                        continue;
                    }
                    (piece as f64 + c.in_flight as f64) / src.speed + src.t2_ms as f64
                }
            };
            if best.as_ref().map_or(true, |(e, _)| ect < *e) {
                best = Some((ect, Pick::Chan(i, c.id)));
            }
        }
        // 新建候选：该来源没有在建通道时才参选（防同源无限堆通道）；全局硬帽 MAX_K。
        if !dialing && total_chans < MAX_K {
            let ect = piece as f64 / src.speed + (src.t1_ms + src.t2_ms) as f64;
            if best.as_ref().map_or(true, |(e, _)| ect < *e) {
                best = Some((ect, Pick::New(i)));
            }
        }
    }
    let Some((_, pick)) = best else {
        return;
    };
    let (tx, target, logmsg) = match pick {
        Pick::Chan(i, chan_id) => {
            let s = &t.sources[i];
            (
                s.tx.clone(),
                DispatchTarget::Channel(chan_id),
                format!(
                    "[派发] 片 [{}, {}) → {} 通道#{}",
                    span.0, span.1, s.label, chan_id
                ),
            )
        }
        Pick::New(i) => {
            let s = &t.sources[i];
            (
                s.tx.clone(),
                DispatchTarget::NewChannel,
                format!(
                    "[扩容] 片 [{}, {}) 新建通道 → {}",
                    span.0, span.1, s.label
                ),
            )
        }
    };
    if tx.send(DispatchMsg { span, target }).is_ok() {
        t.pending.pop_front();
        (log)(&logmsg);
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
    if probe::has_token(url) {
        (log)("[下载器] 链接带 token, 只走直连");
    }
    let mut source_rxs = Vec::new();
    {
        let mut t = table.lock().unwrap();
        for (label, kind) in sources.iter() {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            source_rxs.push(rx);
            t.sources.push(SourceStat {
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
                tx,
            });
        }
        // spawn 前先按来源数登记，避免主循环首拍 worker 还没建连就误判全灭。
        t.alive_workers = sources.len();
    }
    set_status(|s| {
        s.stage = "探测大小".to_string();
        s.channels = Vec::new(); // 面板只显示在建通道：建连 ✅ 后由主循环逐拍填充
    });

    let mut handles = Vec::new();
    for (idx, ((label, kind), rx)) in sources
        .into_iter()
        .zip(source_rxs.into_iter())
        .enumerate()
    {
        let t = table.clone();
        let log = log.clone();
        let save_dir = path.to_string();
        handles.push(tokio::spawn(async move {
            source_worker(idx, label, kind, save_dir, rx, t, log).await;
        }));
    }
    let _guard = WorkerGuard(handles);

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
                    let spans = plan_spans_with_head(total, t.built_count, t.head_len);
                    let n = spans.len();
                    t.pending = spans.into();
                    t.spans_ready = true;
                    (log)(&format!(
                        "[下载器] 总 {total}B, {} 个通道按通道数均分 {} 片",
                        t.built_count, n
                    ));
                }
            }
            // 派发器（主流程）：表时代结束（起步片领完）后，把待派区间按 ECT 发给最优来源。
            dispatch_free(&table, &log);
        }
        let (stream_done, stream_error, stream_written, spans_ready, spans_settled, alive, total) = {
            let t = table.lock().unwrap();
            let settled = t.pending.is_empty()
                && t.sources
                    .iter()
                    .all(|s| s.chans.iter().all(|c| c.spans.is_empty()));
            (
                t.stream_done,
                t.stream_error.clone(),
                t.stream_written,
                t.spans_ready,
                settled,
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
        } else if spans_ready && spans_settled && total > 0 && done >= total {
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
