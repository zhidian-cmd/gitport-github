//! 切片合并：按段位并发拉、按边界泵成单流；段是可缩边界而非固定连接——慢段让尾、断点续拉，不整段判死；交付线只认相对偏移。

use super::super::protocol::{self, BoxBody};
use bytes::Bytes;
use hyper::body::{Body as _, Frame};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use crate::util::LogFn;

/// 单段缓冲上限：快段先到先存，超过就暂时不读它，等交付线推进再读。
pub(super) const SEG_BUFFER_MAX: usize = 2 * 1024 * 1024;
/// 停滞判定 5s。
pub(super) const STALL_MS: u64 = 5_000;
/// 稳态速度：首帧后 350ms 基线、500ms 落定取 150ms 增量；增量为 0 时用整段均速兜底。
const STEADY_BASE_MS: u64 = 350;
const STEADY_RATE_MS: u64 = 500;
/// 连续多少次补发一个字节都没下到就认输（有进展立刻清零）。
pub(super) const MAX_DEAD_FILLS: u32 = 6;
/// 轮询断档超过此值重新起算停滞（忙队首，非上游死）。
const POLL_GAP: Duration = Duration::from_millis(1_500);
/// 体检/重分配兜底时钟 500ms（快段提前下完会提前触发体检）。
const TICK_MS: u64 = 500;

/// 均切 [base, base+len) 为 n 段：零重叠零缝，余数归末段，n 超字节数时收缩。
pub(super) fn split_even(base: u64, len: u64, n: usize) -> Vec<(u64, u64)> {
    if len == 0 {
        return Vec::new();
    }
    let n = (n.max(1) as u64).min(len);
    let per = len / n;
    let mut out = Vec::with_capacity(n as usize);
    let mut s = base;
    for i in 0..n {
        let e = if i + 1 == n { base + len } else { s + per };
        out.push((s, e));
        s = e;
    }
    out
}

/// 客户端 Range 的 (起点, 终点含)；无/多区间/畸形 → None。
pub(super) fn parse_range(range: Option<&str>) -> Option<(u64, Option<u64>)> {
    let spec = range?.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None; // 多区间响应是 multipart/byteranges，切不了
    }
    let (a, b) = spec.trim().split_once('-')?;
    let a: u64 = a.trim().parse().ok()?;
    let b = match b.trim() {
        "" => None,
        s => Some(s.parse::<u64>().ok()?),
    };
    Some((a, b))
}

/// 单字节探片：探文件大小，不切分不记分；直连第一棒、镜像兜底。
pub(super) fn is_probe_range(range: Option<&str>) -> bool {
    matches!(parse_range(range), Some((a, Some(b))) if a == b)
}

/// 从 Content-Range 取文件总长；`*` 或缺失/畸形 → None。
pub(super) fn content_range_total(v: Option<&str>) -> Option<u64> {
    let t = v?.trim().rsplit('/').next()?.trim();
    if t == "*" {
        return None;
    }
    t.parse().ok()
}

/// 取 Content-Range 的区间部分（空格或 "bytes=" 写法）。
fn range_span(v: Option<&str>) -> Option<&str> {
    let s = v?.trim();
    s.strip_prefix("bytes ")
        .or_else(|| s.strip_prefix("bytes="))?
        .split('/')
        .next()
}

/// 本段起点；206 起点必须匹配，否则字节错位。
pub(super) fn content_range_start(v: Option<&str>) -> Option<u64> {
    range_span(v)?.split('-').next()?.trim().parse().ok()
}

/// 本段闭区间终点。用于确认 206 没有越过请求的段边界。
pub(super) fn content_range_end(v: Option<&str>) -> Option<u64> {
    range_span(v)?.split_once('-')?.1.trim().parse().ok()
}

/// 206 起点校验：不匹配当失败走补发。
pub(super) fn check_segment_start(v: Option<&str>, start: u64) -> Result<(), String> {
    match content_range_start(v) {
        Some(got) if got == start => Ok(()),
        Some(got) => Err(format!("206 起点不符: 要 {start}, 拿到 {got}")),
        None => Err("206 缺 Content-Range".to_string()),
    }
}

/// 一段：响应体 + 缓冲 + 实测；边界可被改小。
struct Seg {
    /// 段起点（相对区间）。
    start: u64,
    /// 段终点（相对区间），可被重分配改小。
    end: u64,
    body: BoxBody,
    /// 先到先存的数据，按到达顺序排。
    buf: VecDeque<Bytes>,
    buffered: usize,
    /// 已收到的字节数（含缓冲里还没交付的）。
    got: u64,
    /// 速率起点（首帧到达时刻），算速率用；首帧前为 None。
    first_at: Option<Instant>,
    /// 稳态窗基线：首帧后 350ms 的 (时刻, 字节)，500ms 算速度。
    w1_at: Option<Instant>,
    w1_got: u64,
    /// 段级稳态速度：350→500ms 窗实测；一趟到齐用整段均速。
    /// 一旦落定值不再变；没样本为 None，不动刀、不进 V_fast。
    steady_rate: Option<f64>,
    /// 首帧前的占位起点，仅用于 last_poll 初始化。
    begin: Instant,
    /// 本段所属上游（切尾判据/日志用）。
    owner: String,
    /// 最近一次被轮询的时刻。
    last_poll: Instant,
    /// 开始"推了没数据"的时刻；None = 有数据或没在看。
    stalled_since: Option<Instant>,
    /// 边界被缩过：越过刀口即掐流。
    cut: bool,
    /// 上游已结束（正常收尾、出错、或被停滞收割）。
    done: bool,
    /// 结束原因（仅 done 时有意义）。
    err: Option<std::io::Error>,
}

impl Seg {
    fn new(start: u64, end: u64, at: Instant, body: BoxBody, owner: String) -> Self {
        Seg {
            start,
            end,
            body,
            buf: VecDeque::new(),
            buffered: 0,
            got: 0,
            first_at: None,
            w1_at: None,
            w1_got: 0,
            steady_rate: None,
            begin: at,
            owner,
            last_poll: at,
            stalled_since: None,
            cut: false,
            done: false,
            err: None,
        }
    }

    /// 已收到的位置（= 已交付 + 缓冲）。
    fn pos(&self) -> u64 {
        self.start + self.got
    }

    /// 首帧到达：速率时钟从这一刻起算（爬坡不进分母——爬坡已单独计价）。
    fn on_first_frame(&mut self, at: Instant) {
        if self.first_at.is_none() {
            self.first_at = Some(at);
            self.begin = at;
        }
    }

    /// 记录稳态采样基线；返回 true = 本拍落下速度。
    fn sample_steady(&mut self, now: Instant) -> bool {
        if self.steady_rate.is_some() {
            return false;
        }
        let Some(first) = self.first_at else {
            return false;
        };
        if self.w1_at.is_none() {
            if now.saturating_duration_since(first) >= Duration::from_millis(STEADY_BASE_MS) {
                self.w1_at = Some(now);
                self.w1_got = self.got;
            }
            return false;
        }
        if now.saturating_duration_since(first) < Duration::from_millis(STEADY_RATE_MS) {
            return false;
        }
        let t0 = self.w1_at.unwrap_or(now);
        let el = now.saturating_duration_since(t0).as_secs_f64().max(0.001);
        let bytes = self.got.saturating_sub(self.w1_got);
        if bytes == 0 {
            // 100ms 无字节 = 一趟到齐，留给整段均速兜底。
            return false;
        }
        self.steady_rate = Some(bytes as f64 / el);
        true
    }

    /// 收尾定格速度；出错/停滞段不落样本；返回 true = 本拍落下样本。
    fn freeze(&mut self, now: Instant, ok: bool) -> bool {
        if self.steady_rate.is_some() || !ok {
            return false;
        }
        let Some(first) = self.first_at else {
            return false; // 连首帧都没到，没样本，不动刀、不进基准
        };
        let el = now.saturating_duration_since(first).as_secs_f64().max(0.001);
        // 中途 EOF 按实收计价，避免截断腿被高估。
        let bytes = self
            .got
            .min(self.end.saturating_sub(self.start));
        self.steady_rate = Some(bytes as f64 / el);
        true
    }
}

/// 段级只读快照：供切尾器判抢占 / shed / 公式切，不暴露可变段本身。
#[derive(Clone, Debug)]
pub(super) struct CutView {
    pub(super) start: u64,
    /// 已收到位置（含缓冲）。
    pub(super) pos: u64,
    pub(super) end: u64,
    /// 起跑时刻（首帧前由 begin 起算）。
    pub(super) begin: Instant,
    pub(super) first_at: Option<Instant>,
    /// 段级稳态速度 B/s；首帧不足/无样本为 None。
    pub(super) rate: Option<f64>,
    /// 推了但没收到字节的持续时间。
    pub(super) stalled: Option<Duration>,
    pub(super) done: bool,
    /// 已被切过（越过刀口即掐流）。
    pub(super) cut: bool,
    /// 本段所属通道（看门狗重拨/最快通道爬坡要用）。
    pub(super) owner: String,
    /// 本通道振荡惩罚（速度折算用）；无样本恒 1。
    pub(super) pen: f64,
}

pub(super) struct MergeBody {
    /// 按段起点排序，交付线在其中穿行。
    segs: BTreeMap<u64, Seg>,
    /// 已交付字节（相对区间起点）。
    sent: u64,
    /// 本区间总长。
    total: u64,
    /// 待发请求的区间：缺口、被切掉的尾巴。
    fill: VecDeque<(u64, u64)>,
    /// 区间去重含在途（不只查 fill 队列）。
    inflight: HashSet<(u64, u64)>,
    /// 连续"补发一个字节都没下到"的次数，有进展清零。
    dead_fills: u32,
    /// 上次体检时刻。
    last_tick: Instant,
    /// 新段落定稳态速度后置位，触发提前体检。
    /// 只作触发信号，取走即清。
    done_probe: bool,
    /// 本拍新落定的段级速度 (owner, B/s)。
    steady_events: Vec<(String, f64)>,
    /// 诊断日志（仅生产构造点设置；测试构造保持 None）。
    log: Option<LogFn>,
    finished: bool,
}

impl MergeBody {
    /// segs: (start, end, 起跑时刻, 响应体, 上游)，连续覆盖 [0, total)。
    pub(super) fn new(segs: Vec<(u64, u64, Instant, BoxBody, String)>, total: u64) -> Self {
        MergeBody {
            segs: segs
                .into_iter()
                .map(|(s, e, at, b, owner)| (s, Seg::new(s, e, at, b, owner)))
                .collect(),
            sent: 0,
            total,
            fill: VecDeque::new(),
            inflight: HashSet::new(),
            dead_fills: 0,
            last_tick: Instant::now(),
            done_probe: false,
            steady_events: Vec::new(),
            log: None,
            finished: false,
        }
    }

    /// 挂诊断日志（生产构造点用；测试构造不挂）。
    pub(super) fn with_log(mut self, log: LogFn) -> Self {
        self.log = Some(log);
        self
    }

    pub(super) fn sent(&self) -> u64 {
        self.sent
    }

    pub(super) fn total(&self) -> u64 {
        self.total
    }

    /// 连续补发都空手而归：再试只是烧时间。
    pub(super) fn exhausted(&self) -> bool {
        self.dead_fills >= MAX_DEAD_FILLS
    }

    /// 到体检点否（涓流也要体检）。
    pub(super) fn tick_due(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_tick) < Duration::from_millis(TICK_MS) {
            return false;
        }
        self.last_tick = now;
        true
    }

    /// 段收尾/稳态采样事件：有段刚落定速度就返回 true 并清标志。
    /// 据此提前体检，快段速率立即进基准。
    pub(super) fn take_done_probe(&mut self) -> bool {
        std::mem::take(&mut self.done_probe)
    }

    /// 取走本拍新落定的段级稳态速度，喂镜像级 EMA；取走即清。
    pub(super) fn take_steady_events(&mut self) -> Vec<(String, f64)> {
        std::mem::take(&mut self.steady_events)
    }

    /// 切尾器只读快照：段级首帧/停滞/速度/振荡惩罚，不把可变段借出去。
    pub(super) fn cut_views(&self) -> Vec<CutView> {
        let now = Instant::now();
        self.segs
            .values()
            .map(|s| {
                let st = super::pool::load_of(&s.owner);
                CutView {
                    start: s.start,
                    pos: s.pos(),
                    end: s.end,
                    begin: s.begin,
                    first_at: s.first_at,
                    rate: s.steady_rate,
                    stalled: s.stalled_since.map(|t| now.saturating_duration_since(t)),
                    done: s.done,
                    cut: s.cut,
                    owner: s.owner.clone(),
                    pen: super::ect::vol_penalty(&st),
                }
            })
            .collect()
    }

    /// 取待发区间；派出登记在途，回来才清。
    pub(super) fn take_fill(&mut self) -> Option<(u64, u64)> {
        let iv = self.fill.pop_front()?;
        self.inflight.insert(iv);
        Some(iv)
    }

    /// 起流失败塞回队尾；补发失败记空手，下次换家。
    pub(super) fn retry_fill(&mut self, from: u64, to: u64) {
        self.dead_fills += 1;
        self.inflight.remove(&(from, to));
        self.queue_fill(from, to);
    }

    /// 接管流：[start, end)，owner 来自派发。
    pub(super) fn feed(&mut self, start: u64, end: u64, at: Instant, body: BoxBody, owner: String) {
        self.inflight.remove(&(start, end));
        self.segs.insert(start, Seg::new(start, end, at, body, owner));
    }

    pub(super) fn queue_fill(&mut self, from: u64, to: u64) {
        if to <= from
            || self.fill.iter().any(|&(f, t)| f == from && t == to)
            || self.inflight.contains(&(from, to))
        {
            return;
        }
        self.fill.push_back((from, to));
    }

    /// 推动各段填缓冲，返回是否有进展；缓冲满的段暂不推。
    fn fill_all(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        let now = Instant::now();
        let mut progressed = false;
        let mut just_done = false;
        let mut steady = Vec::new();
        for seg in self.segs.values_mut() {
            // 重分配父段掐流停白下载，须排在缓冲守卫之前。
            if seg.cut && seg.pos() >= seg.end {
                seg.body = protocol::empty_body();
            }
            // 稳态采样不依赖缓冲水位。
            if !seg.done && seg.sample_steady(now) {
                steady.push((seg.owner.clone(), seg.steady_rate.unwrap()));
            }
            if seg.done || seg.buffered >= SEG_BUFFER_MAX {
                continue;
            }
            // 轮询断档（我们在忙队首）：这段没被看着的时间不算停滞。
            if now.saturating_duration_since(seg.last_poll) > POLL_GAP {
                seg.stalled_since = Some(now);
            }
            seg.last_poll = now;
            match std::pin::Pin::new(&mut seg.body).poll_frame(cx) {
                std::task::Poll::Ready(Some(Ok(f))) => {
                    progressed = true;
                    // 非数据帧（trailer 等）直接丢，只关心正文。
                    if let Ok(d) = f.into_data() {
                        let n = d.len() as u64;
                        // 首帧：速率时钟从这一刻起算（爬坡不进分母）。
                        if seg.first_at.is_none() {
                            seg.on_first_frame(now);
                        }
                        seg.buffered += d.len();
                        seg.got += n;
                        seg.buf.push_back(d);
                        seg.stalled_since = None;
                    }
                }
                std::task::Poll::Ready(Some(Err(e))) => {
                    progressed = true;
                    seg.freeze(now, false); // 出错段不落速度样本
                    seg.done = true;
                    seg.err = Some(e);
                }
                std::task::Poll::Ready(None) => {
                    progressed = true;
                    // 诊断：段 EOF 时实收 vs 声明长度，分辨下完还是截断。
                    if let Some(log) = &self.log {
                        let declared = seg.end.saturating_sub(seg.start);
                        let ms = now.saturating_duration_since(seg.begin).as_millis();
                        (log)(&format!(
                            "[段EOF] [{}..{}) 实收{}/声明{}B 耗时{}ms owner={}",
                            seg.start, seg.end, seg.got, declared, ms, seg.owner
                        ));
                    }
                    if seg.freeze(now, true) {
                        // 提前下完：定格首帧剔除后的均速，供别人当"最快"基准并喂 EMA。
                        steady.push((seg.owner.clone(), seg.steady_rate.unwrap()));
                    }
                    seg.done = true;
                    just_done = true; // 借用结束后交给驱动循环提前体检，不在这里直接 rebalance
                }
                std::task::Poll::Pending => {
                    seg.stalled_since.get_or_insert(now);
                }
            }
        }
        if just_done || !steady.is_empty() {
            self.done_probe = true;
        }
        self.steady_events.extend(steady);
        progressed
    }

    /// 收尸停滞段：缩边界、缺口排补发，缓冲字节不丢。
    pub(super) fn reap_stalled(&mut self, now: Instant) -> bool {
        let mut any = false;
        let mut tails: Vec<(u64, u64)> = Vec::new();
        for seg in self.segs.values_mut() {
            if seg.done {
                continue;
            }
            let Some(since) = seg.stalled_since else {
                continue;
            };
            if now.saturating_duration_since(since) < Duration::from_millis(STALL_MS) {
                continue;
            }
            let pos = seg.pos();
            if pos >= seg.end {
                continue; // 收齐了，只等它自己 EOF
            }
            let old_end = seg.end;
            seg.end = pos;
            seg.body = protocol::empty_body();
            seg.freeze(now, false); // 停滞段不落速度样本（不进基准、不喂 EMA）
            seg.done = true;
            seg.err = Some(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "段停滞，尾巴转补发",
            ));
            tails.push((pos, old_end));
            any = true;
        }
        // 迭代结束后再排队（queue_fill 借整个 self）。
        for (pos, old_end) in tails {
            self.queue_fill(pos, old_end);
        }
        any
    }

    /// 边界缩到 cut，[cut, old_end) 排补发；cut == pos 整段让出，到新边界掐流。
    /// 切尾器统一走这一个执行口。
    pub(super) fn cut(&mut self, start: u64, cut: u64) -> Option<(u64, u64)> {
        let seg = self.segs.get_mut(&start)?;
        let old_end = seg.end;
        if cut < seg.pos() || cut >= old_end {
            return None;
        }
        seg.end = cut;
        seg.cut = true;
        self.queue_fill(cut, old_end);
        Some((cut, old_end))
    }
}

impl hyper::body::Body for MergeBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let me = self.get_mut();
        loop {
            if me.finished {
                return std::task::Poll::Ready(None);
            }
            let sent = me.sent;
            if sent >= me.total {
                me.finished = true;
                return std::task::Poll::Ready(None);
            }
            // 交付线所在的段：起点不晚于 sent、终点晚于 sent 的那个。
            let key = me
                .segs
                .range(..=sent)
                .next_back()
                .map(|(&k, _)| k)
                .filter(|k| me.segs.get(k).is_some_and(|s| sent < s.end));
            let Some(k) = key else {
                // 开头是握持洞（15% 首块未放行）：仍要泵其余段跑出速度样本，
                // 否则测速事件永远不来、首块永不解锁。洞等派发器补上。
                me.fill_all(cx);
                return std::task::Poll::Pending;
            };
            // 缩边界后父流还在跑：交到新边界就放手，连接不必再读。
            if sent >= me.segs[&k].end {
                me.segs.remove(&k);
                continue;
            }
            let mut emit: Option<Bytes> = None;
            let mut hole: Option<u64> = None;
            {
                let seg = me.segs.get_mut(&k).expect("已判存在");
                if let Some(chunk) = seg.buf.pop_front() {
                    seg.buffered -= chunk.len();
                    let room = (seg.end - sent) as usize;
                    if room >= chunk.len() {
                        emit = Some(chunk);
                    } else if room > 0 {
                        // 越过边界的部分归接手的那条流，这里丢掉。
                        emit = Some(chunk.slice(..room));
                    } else {
                        continue; // 整块在边界外
                    }
                } else if seg.done {
                    hole = Some(seg.end);
                }
            }
            if let Some(chunk) = emit {
                if !chunk.is_empty() {
                    me.sent += chunk.len() as u64;
                    me.dead_fills = 0; // 有字节流动，补发不算白跑
                    return std::task::Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                continue;
            }
            if let Some(end) = hole {
                if sent < end {
                    // 这段没交完就断了：缩到交付线，剩下的排补发，本轮到此为止。
                    if me.segs[&k].got == 0 {
                        me.dead_fills += 1; // 一个字节都没给，算空手
                    }
                    me.segs.remove(&k);
                    me.queue_fill(sent, end);
                    return std::task::Poll::Ready(None);
                }
                me.segs.remove(&k);
                continue;
            }
            // 队首没货先推其余段；全体无进展才是真 Pending。
            if me.fill_all(cx) {
                continue;
            }
            return std::task::Poll::Pending;
        }
    }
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
/// 起流失败重试间隔 250ms。
const FILL_RETRY_BACKOFF: Duration = Duration::from_millis(250);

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
                            if matches!(msg, Filled::Err { .. }) {
                                tokio::time::sleep(FILL_RETRY_BACKOFF).await;
                            }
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
#[path = "../../../tests/server/mitm/merge.rs"]
mod tests;
