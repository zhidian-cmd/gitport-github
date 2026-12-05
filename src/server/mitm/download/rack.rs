//! 通道架：通道唯一户口本——按 URL 分桶、桶内按来源组织（镜像与直连同架各归各列）。
//! 通道常驻户口，只有状态切换（忙碌/空闲），没有借出归还这回事；
//! 空闲时连接住在户口里，忙碌时连接在供数方手里，户口行照常记数。
//! 速度不在这里（智能助手独占）；本架只记身份、状态与任务账，全局只读快照谁都能看。
//! 拨号原语 borrow 也住这（名额账与户口同家）。
#![allow(dead_code)]

use crate::robot::hands as dial;
use crate::robot::hands::Dialed;
use crate::server::protocol::BoxBody;
use crate::server::upstream::{self, H1Upstream};
use crate::util::{lock, LogFn};
use super::speedman;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// 单 IP 活跃通道死顶：户口 + 拨号中计入。
const PER_IP_CAP: usize = 32;
/// 全架活跃通道总顶。
const TOTAL_CAP: usize = 128;
/// 空闲通道寿命：惰性清（连接随 Drop 断连）；忙碌中的不清。
const IDLE_SECS: u64 = 90;

/// 通道状态：接活转忙碌，干完转空闲。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SlotState {
    Idle,
    Busy,
}

/// 排队的一片活：发什么（请求）、给谁交（应答口）、多大（声明字节，排队账用）。
pub(crate) struct SliceJob {
    pub(crate) req: hyper::Request<BoxBody>,
    pub(crate) tx: tokio::sync::oneshot::Sender<hyper::Response<BoxBody>>,
    pub(crate) bytes: u64,
}

/// 来源列头：锁定 IP、建连估计（ECT 新建项）、爬坡记忆（新建通道尚无实测时用）、甩单标记。
#[derive(Default)]
struct SourceHead {
    locked_ip: String,
    dial_est: Option<Duration>,
    ramp_mem: Option<Duration>,
    /// 甩单出局：这个来源把请求甩给别人不给数据，永不再选它建腿。
    kicked: bool,
}

/// 一条通道的户口行：身份、状态、任务账、空闲时的连接本体。
struct Ledger {
    id: u64,
    source: String,
    ip: String,
    ramp: Option<Duration>,
    birth: Option<Duration>,
    state: SlotState,
    /// 空闲时连接住这里；忙碌时 None（连接在供数方的 Channel 包里）。
    up: Option<H1Upstream>,
    /// 交付计数，与在途供数包共享同一份：智能助手盯这个。
    counter: Arc<AtomicU64>,
    /// 在途任务的已收未交字节（供数侧记账，ECT 用）。
    inflight: u64,
    /// 排队任务（忙碌通道接下的片）。
    queue: VecDeque<SliceJob>,
    touched: Instant,
}

impl Ledger {
    fn queued_bytes(&self) -> u64 {
        self.queue.iter().map(|j| j.bytes).sum()
    }
}

/// 在途供数包：开工取出的实物——连接与计数器随身，户口行留在架上记状态。
pub(crate) struct Channel {
    pub(crate) id: u64,
    /// 来源标签：None = 直连。
    pub(crate) name: Option<String>,
    pub(crate) ip: String,
    /// 直连腿跟跳落点：只在本 URL 桶内有效。
    pub(crate) resolved: Option<String>,
    pub(crate) up: H1Upstream,
    /// 首字节耗时（竞速实测；ECT 爬坡项）。
    pub(crate) ramp: Option<Duration>,
    /// 建连耗时（出生爬坡；ECT 新建项）。
    pub(crate) birth: Option<Duration>,
    /// 交付计数（户口行共享同一 Arc）：供数方加，助手读。
    pub(crate) counter: Arc<AtomicU64>,
}

impl Channel {
    pub(crate) fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("直连")
    }
}

#[derive(Default)]
struct Bucket {
    chans: Vec<Ledger>,
    heads: HashMap<String, SourceHead>,
}

#[derive(Default)]
struct Rack {
    buckets: HashMap<String, Bucket>,
    /// IP → 拨号中条数（与户口合算上限）。
    dialing: HashMap<String, usize>,
    next_id: u64,
}

static RACK: LazyLock<Mutex<Rack>> = LazyLock::new(|| Mutex::new(Rack::default()));
fn rlock() -> MutexGuard<'static, Rack> {
    lock(&RACK)
}

/// 惰性清扫：空闲超时的行直接除名（连接随 Drop 断连）；忙碌中的不动。
fn sweep(g: &mut Rack) {
    let now = Instant::now();
    for b in g.buckets.values_mut() {
        b.chans.retain(|c| {
            c.state == SlotState::Busy
                || now.duration_since(c.touched) < Duration::from_secs(IDLE_SECS)
        });
    }
    g.buckets.retain(|_, b| !b.chans.is_empty() || !b.heads.is_empty());
}

fn alive_count(g: &Rack) -> usize {
    g.buckets.values().map(|b| b.chans.len()).sum::<usize>() + g.dialing.values().sum::<usize>()
}

fn stock_ip_count(g: &Rack, ip: &str) -> usize {
    g.dialing.get(ip).copied().unwrap_or(0)
        + g.buckets
            .values()
            .flat_map(|b| b.chans.iter())
            .filter(|c| c.ip == ip)
            .count()
}

/// 拨号成绩回写列头：锁定 IP、建连估计（近期滑动平均，权重 0.25）。
pub(crate) fn note_dial(key: &str, source: &str, ip: &str, dur: Duration) {
    let mut g = rlock();
    let h = g
        .buckets
        .entry(key.to_string())
        .or_default()
        .heads
        .entry(source.to_string())
        .or_default();
    h.locked_ip = ip.to_string();
    h.dial_est = Some(match h.dial_est {
        Some(old) => old.mul_f64(0.75) + dur.mul_f64(0.25),
        None => dur,
    });
}

/// 拨号原语产出供数包（镜像腿用；直连腿在 borrow 内部发号）。
pub(crate) fn new_channel(
    name: Option<String>,
    ip: String,
    up: H1Upstream,
    birth: Option<Duration>,
) -> Channel {
    let mut g = rlock();
    let id = g.next_id;
    g.next_id = g.next_id.wrapping_add(1);
    Channel {
        id,
        name,
        ip,
        resolved: None,
        up,
        ramp: None,
        birth,
        counter: Arc::new(AtomicU64::new(0)),
    }
}

/// 入架待命（Idle）：拨号产出登记进户口；架满弃置（连接随 Drop 断连）。
pub(crate) fn register_channel(key: &str, ch: Channel) -> bool {
    let mut g = rlock();
    sweep(&mut g);
    if alive_count(&g) >= TOTAL_CAP {
        return false;
    }
    let source = ch.label().to_string();
    let b = g.buckets.entry(key.to_string()).or_default();
    b.heads.entry(source.clone()).or_default();
    b.chans.push(Ledger {
        id: ch.id,
        source,
        ip: ch.ip.clone(),
        ramp: ch.ramp,
        birth: ch.birth,
        state: SlotState::Idle,
        up: Some(ch.up),
        counter: ch.counter,
        inflight: 0,
        queue: VecDeque::new(),
        touched: Instant::now(),
    });
    true
}

/// 入架即开工（Busy）：补拨直接交付的通道——只登记身份行，
/// 连接留在调用方手里（忙碌期间连接不在户口）。
pub(crate) fn register_busy(key: &str, ch: &Channel) -> bool {
    let mut g = rlock();
    sweep(&mut g);
    if alive_count(&g) >= TOTAL_CAP {
        return false;
    }
    let source = ch.label().to_string();
    let b = g.buckets.entry(key.to_string()).or_default();
    b.heads.entry(source.clone()).or_default();
    b.chans.push(Ledger {
        id: ch.id,
        source,
        ip: ch.ip.clone(),
        ramp: ch.ramp,
        birth: ch.birth,
        state: SlotState::Busy,
        up: None,
        counter: Arc::clone(&ch.counter),
        inflight: 0,
        queue: VecDeque::new(),
        touched: Instant::now(),
    });
    true
}

/// 开工：取空闲通道（爬坡升序，None 殿后）置忙碌，连接随身带走。
pub(crate) fn take(key: &str, n: usize) -> Vec<Channel> {
    let mut g = rlock();
    sweep(&mut g);
    let bucket = match g.buckets.get_mut(key) {
        Some(b) => b,
        None => return Vec::new(),
    };
    let mut idle: Vec<usize> = bucket
        .chans
        .iter()
        .enumerate()
        .filter(|(_, c)| c.state == SlotState::Idle)
        .map(|(i, _)| i)
        .collect();
    idle.sort_by(|&a, &b| match (bucket.chans[a].ramp, bucket.chans[b].ramp) {
        (Some(x), Some(y)) => x.cmp(&y).then(a.cmp(&b)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(&b),
    });
    let mut out = Vec::new();
    for i in idle.into_iter().take(n) {
        let c = &mut bucket.chans[i];
        let Some(up) = c.up.take() else { continue };
        c.state = SlotState::Busy;
        c.touched = Instant::now();
        out.push(Channel {
            id: c.id,
            name: if c.source == "直连" { None } else { Some(c.source.clone()) },
            ip: c.ip.clone(),
            resolved: None,
            up,
            ramp: c.ramp,
            birth: c.birth,
            counter: Arc::clone(&c.counter),
        });
    }
    out
}

/// 开工：领指定空闲通道（调度台裁决的胜者按号领用；被别人领走 = None）。
pub(crate) fn take_id(key: &str, id: u64) -> Option<Channel> {
    let mut g = rlock();
    sweep(&mut g);
    let b = g.buckets.get_mut(key)?;
    let row = b.chans.iter_mut().find(|c| c.id == id)?;
    if row.state != SlotState::Idle {
        return None;
    }
    let up = row.up.take()?;
    row.state = SlotState::Busy;
    row.touched = Instant::now();
    Some(Channel {
        id: row.id,
        name: if row.source == "直连" { None } else { Some(row.source.clone()) },
        ip: row.ip.clone(),
        resolved: None,
        up,
        ramp: row.ramp,
        birth: row.birth,
        counter: Arc::clone(&row.counter),
    })
}

/// 收工：连接交回户口置空闲；爬坡以实测值回写（竞速更新的包值优先）。
pub(crate) fn restock(key: &str, ch: Channel) {
    let mut g = rlock();
    sweep(&mut g);
    let Some(b) = g.buckets.get_mut(key) else { return };
    let Some(row) = b.chans.iter_mut().find(|c| c.id == ch.id) else { return };
    row.up = Some(ch.up);
    row.state = SlotState::Idle;
    row.ramp = ch.ramp;
    row.inflight = 0; // 片完成收工，在途账清零
    row.touched = Instant::now();
    let h = b.heads.entry(row.source.clone()).or_default();
    h.ramp_mem = ch.ramp.or(h.ramp_mem);
}

/// 除名：通道已死/被弃（连接随 Drop 断连），户口划掉。
pub(crate) fn retire_chan(key: &str, id: u64) {
    let mut g = rlock();
    let Some(b) = g.buckets.get_mut(key) else { return };
    b.chans.retain(|c| c.id != id);
    if b.chans.is_empty() && b.heads.is_empty() {
        g.buckets.remove(key);
    }
}

/// 该 URL 名下是否还有供数中的通道（兜底收尸前的活性复核）。
pub(crate) fn has_busy(key: &str) -> bool {
    let g = rlock();
    g.buckets
        .get(key)
        .is_some_and(|b| b.chans.iter().any(|c| c.state == SlotState::Busy))
}

/// 会话收尸：整个桶除名。Idle 行连接随 Drop 断连；Busy 行的连接在供数方
/// 手里，行删后供数方收工找不到户口即静默断连——收尸已确认无供数，
/// 竞态窗口（检查后新片刚开供）极窄且只损一片，客户端自动重试。
pub(crate) fn evict(key: &str) {
    let mut g = rlock();
    g.buckets.remove(key);
}

/// 在途通道数（忙碌行；补拨预算用）。
pub(crate) fn borrowed_count(key: &str) -> usize {
    let mut g = rlock();
    sweep(&mut g);
    g.buckets
        .get(key)
        .map(|b| b.chans.iter().filter(|c| c.state == SlotState::Busy).count())
        .unwrap_or(0)
}

/// 非阻塞取一条闲通道（救援用）：库存空 = None，绝不拨号。
pub(crate) fn try_spare(key: &str) -> Option<Channel> {
    take(key, 1).into_iter().next()
}

/// 排队：忙碌通道接下的片挂进户口队列。
pub(crate) fn enqueue(key: &str, id: u64, job: SliceJob) -> bool {
    let mut g = rlock();
    let Some(b) = g.buckets.get_mut(key) else { return false };
    let Some(row) = b.chans.iter_mut().find(|c| c.id == id) else { return false };
    row.queue.push_back(job);
    row.touched = Instant::now();
    true
}

/// 供数方取下一个排队任务（干完手头的才来取）。
pub(crate) fn dequeue(key: &str, id: u64) -> Option<SliceJob> {
    let mut g = rlock();
    let b = g.buckets.get_mut(key)?;
    let row = b.chans.iter_mut().find(|c| c.id == id)?;
    row.queue.pop_front()
}

/// 开工记账：声明本任务总字节（在途账 = 声明 - 已交付）。
pub(crate) fn note_task(key: &str, id: u64, declared: u64) {
    let mut g = rlock();
    let Some(b) = g.buckets.get_mut(key) else { return };
    let Some(row) = b.chans.iter_mut().find(|c| c.id == id) else { return };
    row.inflight = declared;
    row.touched = Instant::now();
}

/// 交付记账：本任务已收未交字节随交付递减。
pub(crate) fn note_delivered(key: &str, id: u64, n: u64) {
    let mut g = rlock();
    let Some(b) = g.buckets.get_mut(key) else { return };
    let Some(row) = b.chans.iter_mut().find(|c| c.id == id) else { return };
    row.inflight = row.inflight.saturating_sub(n);
}

/// 竞速实测回写：通道爬坡 + 来源爬坡记忆。
pub(crate) fn set_ramp(key: &str, id: u64, ramp: Duration) {
    let mut g = rlock();
    let Some(b) = g.buckets.get_mut(key) else { return };
    let Some(row) = b.chans.iter_mut().find(|c| c.id == id) else { return };
    row.ramp = Some(ramp);
    let h = b.heads.entry(row.source.clone()).or_default();
    h.ramp_mem = Some(ramp);
}

/// 甩单出局：来源把请求甩给别人不给数据——标记永不再选（户口留着防甩单环回炉）。
pub(crate) fn mark_kicked(key: &str, source: &str) {
    let mut g = rlock();
    let h = g
        .buckets
        .entry(key.to_string())
        .or_default()
        .heads
        .entry(source.to_string())
        .or_default();
    h.kicked = true;
}

/// 该来源是否已甩单出局。
pub(crate) fn source_kicked(key: &str, source: &str) -> bool {
    let g = rlock();
    g.buckets
        .get(key)
        .and_then(|b| b.heads.get(source))
        .is_some_and(|h| h.kicked)
}

/// 甩单学到的真源：登记来源户口（已有/已出局都不动）。
pub(crate) fn note_jump_source(key: &str, source: &str) {
    let mut g = rlock();
    let b = g.buckets.entry(key.to_string()).or_default();
    if b.heads.get(source).is_some_and(|h| h.kicked) {
        return; // 甩单环（A 甩 B、B 甩回 A）：已出局的不再回炉
    }
    b.heads.entry(source.to_string()).or_default();
}

/// 该来源名下是否已有通道（甩单接手时避免重复建腿）。
pub(crate) fn has_source_chan(key: &str, source: &str) -> bool {
    let mut g = rlock();
    sweep(&mut g);
    g.buckets
        .get(key)
        .is_some_and(|b| b.chans.iter().any(|c| c.source == source))
}

/// 助手专用巡检行：全部在架通道（含空闲），交付计数器随行。
pub(crate) struct WatchRow {
    pub(crate) url: String,
    pub(crate) id: u64,
    pub(crate) source: String,
    pub(crate) counter: Arc<AtomicU64>,
    pub(crate) busy: bool,
}

/// 助手巡检：全架通道清单（只读，不碰状态）。
pub(crate) fn watch_scan() -> Vec<WatchRow> {
    let mut g = rlock();
    sweep(&mut g);
    let mut out = Vec::new();
    for (url, b) in &g.buckets {
        for c in &b.chans {
            out.push(WatchRow {
                url: url.clone(),
                id: c.id,
                source: c.source.clone(),
                counter: Arc::clone(&c.counter),
                busy: c.state == SlotState::Busy,
            });
        }
    }
    out
}

/// ECT 候选：一条在架通道（busy/inflight/queued 齐备）或一个"新建"虚拟位。
/// 速度字段由智能助手供给；新建候选永远参赛，是否新建只看比赛。
pub(crate) struct Candidate {
    pub(crate) chan_id: Option<u64>,
    pub(crate) source: String,
    pub(crate) busy: bool,
    pub(crate) speed_bps: Option<u64>,
    pub(crate) ramp: Option<Duration>,
    pub(crate) birth: Option<Duration>,
    pub(crate) inflight: u64,
    pub(crate) queued: u64,
}

/// 候选视图：sources 全集（镜像链 + 直连）逐来源报在架通道 + 一个新建虚拟位。
pub(crate) fn candidates(key: &str, sources: &[&str]) -> Vec<Candidate> {
    speedman::ensure_started();
    let mut g = rlock();
    sweep(&mut g);
    let b = g.buckets.get(key);
    let mut out = Vec::new();
    for source in sources {
        if let Some(b) = b {
            for c in b.chans.iter().filter(|c| c.source == *source) {
                out.push(Candidate {
                    chan_id: Some(c.id),
                    source: (*source).to_string(),
                    busy: c.state == SlotState::Busy,
                    speed_bps: speedman::chan_speed(key, c.id),
                    ramp: c.ramp,
                    birth: c.birth,
                    inflight: c.inflight,
                    queued: c.queued_bytes(),
                });
            }
        }
        // 新建虚拟位：永远参赛（建连估计用来源头账，爬坡用来源记忆）；
        // 甩单出局源不生成——这个资产永不再选它。
        if b.and_then(|b| b.heads.get(*source)).is_some_and(|h| h.kicked) {
            continue;
        }
        let head = b.and_then(|b| b.heads.get(*source));
        out.push(Candidate {
            chan_id: None,
            source: (*source).to_string(),
            busy: false,
            speed_bps: speedman::source_speed(key, source),
            ramp: head.and_then(|h| h.ramp_mem),
            birth: head.and_then(|h| h.dial_est),
            inflight: 0,
            queued: 0,
        });
    }
    out
}

/// 单条通道的户口快照行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChanView {
    pub(crate) id: u64,
    pub(crate) state: SlotState,
    pub(crate) ramp_ms: Option<u128>,
    pub(crate) birth_ms: Option<u128>,
    pub(crate) queued_bytes: u64,
}

/// 来源看货快照：来源列头 + 名下各通道户口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceView {
    pub(crate) source: String,
    pub(crate) locked_ip: String,
    pub(crate) dial_est_ms: Option<u128>,
    pub(crate) chans: Vec<ChanView>,
}

/// 看货：按 URL 报来源矩阵快照（全局只读）。
pub(crate) fn snapshot(key: &str) -> Vec<SourceView> {
    let mut g = rlock();
    sweep(&mut g);
    let Some(b) = g.buckets.get(key) else { return Vec::new() };
    let mut sources: Vec<String> = b.heads.keys().cloned().collect();
    for c in &b.chans {
        if !sources.contains(&c.source) {
            sources.push(c.source.clone());
        }
    }
    let mut out = Vec::new();
    for source in sources {
        let chans = b
            .chans
            .iter()
            .filter(|c| c.source == source)
            .map(|c| ChanView {
                id: c.id,
                state: c.state,
                ramp_ms: c.ramp.map(|d| d.as_millis()),
                birth_ms: c.birth.map(|d| d.as_millis()),
                queued_bytes: c.queued_bytes(),
            })
            .collect();
        let h = b.heads.get(&source);
        out.push(SourceView {
            locked_ip: h.map(|x| x.locked_ip.clone()).unwrap_or_default(),
            dial_est_ms: h.and_then(|x| x.dial_est.map(|d| d.as_millis())),
            source,
            chans,
        });
    }
    out.sort_by(|a, b| a.source.cmp(&b.source));
    out
}

/// 拨号原语：直连 h1.1，按 IP 轮转、单 IP 单腿互斥、TCP 死亡退避，窗到点收多少算多少。
/// 只拨号不入架（入架由 register_channel/register_busy 决定），建连成绩回写列头。
pub(crate) async fn borrow(
    key: &str,
    host: &str,
    want: usize,
    window: Duration,
    log: &LogFn,
) -> Vec<Channel> {
    let mut out: Vec<Channel> = Vec::new();
    // ① 名额规划：滤掉死亡冷却与带 ECH 的候选，按 IP 轮转占名额防超订。
    let plan: Vec<String> = {
        let mut g = rlock();
        let total_alive = alive_count(&g);
        let cands = dial::dial_candidates(host);
        let eligible: Vec<&crate::pool::route::NodeIp> = cands
            .iter()
            .filter(|c| c.ech.is_none() && stock_ip_count(&g, &c.ip) < PER_IP_CAP)
            .collect();
        let mut plan = Vec::with_capacity(want);
        let mut i = 0usize;
        let spins_max = eligible.len() * (PER_IP_CAP + 1) + want;
        while plan.len() < want
            && !eligible.is_empty()
            && total_alive + plan.len() < TOTAL_CAP
            && i < spins_max
        {
            let ip = eligible[i % eligible.len()].ip.clone();
            i += 1;
            if stock_ip_count(&g, &ip) >= PER_IP_CAP {
                continue;
            }
            if !dial::claim_dial(&ip) {
                continue;
            }
            *g.dialing.entry(ip.clone()).or_default() += 1;
            plan.push(ip);
        }
        plan
    };
    if plan.len() < want {
        (log)(&format!("[通道架] {host} 名额紧张/候选受限, 规划 {}/{}", plan.len(), want));
    }
    // ② 并发拨（规划阶段已认领互斥，同 IP 单腿；拨号原语自带超时界）。
    if !plan.is_empty() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(
            usize,
            Result<(String, H1Upstream, Duration), (String, String)>,
        )>(plan.len());
        for (slot, ip) in plan.iter().enumerate() {
            let tx = tx.clone();
            let host = host.to_string();
            let ip = ip.clone();
            tokio::spawn(async move {
                let t0 = Instant::now();
                let r = dial::dial_one_h1(&ip).await;
                dial::release_dial(&ip);
                let dt = t0.elapsed();
                match r {
                    Ok(conn @ Dialed::Tls(_)) => {
                        dial::cursor_note(&host, &ip, true);
                        match upstream::h1_from_dialed(&host, conn).await {
                            Ok(up) => {
                                let _ = tx.send((slot, Ok((ip, up, dt)))).await;
                            }
                            Err(e) => {
                                let _ = tx.send((slot, Err((ip, format!("h1 握手失败({e})"))))).await;
                            }
                        }
                    }
                    Ok(Dialed::Plain(_)) => unreachable!("h1.1 拨号恒 Tls"),
                    Err(e) => {
                        dial::cursor_note(&host, &ip, false);
                        let dead = matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        );
                        if dead {
                            dial::note_dead(&ip);
                        }
                        let _ = tx.send((slot, Err((ip, format!("{e} ({}ms)", dt.as_millis()))))).await;
                    }
                }
            });
        }
        drop(tx);
        let deadline = Instant::now() + window;
        let mut reported = vec![false; plan.len()];
        while reported.iter().any(|&r| !r) {
            let remain = deadline.saturating_duration_since(Instant::now());
            let msg = if remain.is_zero() {
                None
            } else {
                match tokio::time::timeout(remain, rx.recv()).await {
                    Ok(m) => m,
                    Err(_) => None,
                }
            };
            let Some((slot, res)) = msg else { break };
            reported[slot] = true;
            match res {
                Ok((ip, up, dt)) => {
                    note_dial(key, "直连", &ip, dt);
                    let mut g = rlock();
                    if let Some(n) = g.dialing.get_mut(&ip) {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            g.dialing.remove(&ip);
                        }
                    }
                    let id = g.next_id;
                    g.next_id = g.next_id.wrapping_add(1);
                    out.push(Channel {
                        id,
                        name: None,
                        ip,
                        resolved: None,
                        up,
                        ramp: None,
                        birth: Some(dt),
                        counter: Arc::new(AtomicU64::new(0)),
                    });
                }
                Err((ip, why)) => {
                    let mut g = rlock();
                    if let Some(n) = g.dialing.get_mut(&ip) {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            g.dialing.remove(&ip);
                        }
                    }
                    (log)(&format!("[通道架] {host} 拨 {ip} 失败({why})"));
                }
            }
        }
        // 未归槽位核销（迟到腿的连接随发送失败自弃）。
        for (slot, ip) in plan.iter().enumerate() {
            if !reported[slot] {
                let mut g = rlock();
                if let Some(n) = g.dialing.get_mut(ip) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        g.dialing.remove(ip);
                    }
                }
            }
        }
    }
    if out.is_empty() && !plan.is_empty() {
        (log)(&format!("[通道架] {host} 收 0 条(规划 {}), 全灭", plan.len()));
    }
    out
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/rack.rs"]
mod tests;
