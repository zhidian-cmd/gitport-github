//! h1.1 通道架：download 唯一的通道账本（账户统一后镜像与直连都记在这一本账里）。
//!
//! 账本按【完整 URL（host+路径）】分桶：一个文件一个桶。直连腿跟跳后记下的落点
//! 随通道归架，只在本桶内复用——不会被另一个文件的分片领走拉错文件。优选机器人
//! 不再另立按资产存货的栈：领、还、救援补拨全走本架。
//!
//! 每条通道带身份与成绩：来源标签、编号、出生爬坡、稳态速度、等首字节；另立
//! 来源列头账（锁定 IP、建连估计、历史平均速度带衰减）。速度账按 30 秒线性衰减。
//!
//! 三个口子（给后续派活循环用）：看货 snapshot、点名领 take_by_id、回写 write_speed。
//! 上限是保险丝不是日常水位：单 IP 至多 32 条、全架总顶 128 条；闲置 90 秒惰性清。
//! 拨号原语保持无状态——给什么 IP 拨什么，库存、列头、上限都是本架自己的账。
//!
//! 速度账字段（编号/出生爬坡/稳态速度）与看货、点名领、回写三个口子是阶段一
//! 先建好的地基，阶段二/三的派活循环才接线调用——当前生产路径尚未读取，故对
//! 这些预备接口豁免 dead_code；阶段一测试已逐项覆盖（见 rack 测试 5 个钉子）。
#![allow(dead_code)]

use crate::robot::hands as dial;
use crate::robot::hands::Dialed;
use crate::server::upstream::{self, H1Upstream};
use crate::util::{lock, LogFn};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// 单 IP 活跃通道死顶（库存 + 拨号中；在外通道从宽不计，保险丝不误伤）。
const PER_IP_CAP: usize = 32;
/// 全架活跃通道总顶。
const TOTAL_CAP: usize = 128;
/// 闲置通道寿命：借/还时惰性清。
const IDLE_SECS: u64 = 90;
/// 速度账衰减窗：30 秒线性缩水到 0。
const SPEED_DECAY: Duration = Duration::from_secs(30);
/// 爬坡等价窗：与最快通道差 ≤200ms 视为同档，窗内按来源均衡发放。
const EQUIV_TOL: Duration = Duration::from_millis(200);

/// 稳态速度采样：字节/秒 + 采样时刻；读时按 30 秒线性衰减。
#[derive(Clone, Copy)]
struct SpeedSample {
    bps: u64,
    at: Instant,
}
impl SpeedSample {
    fn effective(&self) -> u64 {
        let age = self.at.elapsed().as_secs_f64();
        let keep = 1.0 - (age / SPEED_DECAY.as_secs_f64()).min(1.0);
        (self.bps as f64 * keep) as u64
    }
}

/// 来源列头（矩阵的一列）：锁定 IP、建连估计、历史平均速度（带衰减）、发放次数。
#[derive(Default)]
struct SourceHead {
    ip: String,
    dial_est: Option<Duration>,
    hist_speed: Option<SpeedSample>,
    served: usize,
}
impl SourceHead {
    fn hist_bps(&self) -> Option<u64> {
        self.hist_speed.map(|s| s.effective())
    }
}

/// 一条通道 = 账本的一行。
pub(crate) struct Channel {
    pub(crate) id: u64,
    /// 来源标签：None = 直连。
    pub(crate) name: Option<String>,
    pub(crate) ip: String,
    /// 直连腿跟跳落点：只在本 URL 桶内有效，随通道归架。
    pub(crate) resolved: Option<String>,
    pub(crate) up: H1Upstream,
    /// 等首字节：热通道一个来回（零字节探测实测）。
    pub(crate) ramp: Option<Duration>,
    /// 出生爬坡：刚拨时的建连+爬坡耗时。
    pub(crate) birth: Option<Duration>,
    speed: Option<SpeedSample>,
    touched: Instant,
}
impl Channel {
    pub(crate) fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("直连")
    }
    /// 衰减后的稳态速度；未测给 None。
    pub(crate) fn speed_bps(&self) -> Option<u64> {
        self.speed.map(|s| s.effective())
    }
    fn new(id: u64, name: Option<String>, ip: String, up: H1Upstream, birth: Option<Duration>) -> Self {
        Self { id, name, ip, resolved: None, up, ramp: None, birth, speed: None, touched: Instant::now() }
    }
}

/// 看货快照的一行：一个来源列 + 名下空闲通道的成绩。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceView {
    pub(crate) source: String,
    pub(crate) locked_ip: String,
    pub(crate) dial_est_ms: Option<u128>,
    pub(crate) hist_bps: Option<u64>,
    /// (编号, 稳态速度B/s, 等首字节ms, 出生爬坡ms)
    pub(crate) chans: Vec<(u64, Option<u64>, Option<u128>, Option<u128>)>,
}

#[derive(Default)]
struct Rack {
    /// 完整 URL → 空闲通道桶（镜像与直连同住，同一文件各来源并列）。
    stock: HashMap<String, Vec<Channel>>,
    /// 完整 URL → 在外通道数（本体在门/看门狗手里，架只记数）。
    handed: HashMap<String, usize>,
    /// 完整 URL → 来源 → 列头账。
    heads: HashMap<String, HashMap<String, SourceHead>>,
    /// IP → 拨号中的条数（与库存合算上限）。
    dialing: HashMap<String, usize>,
    next_id: u64,
}
static RACK: LazyLock<Mutex<Rack>> = LazyLock::new(|| Mutex::new(Rack::default()));
fn rlock() -> MutexGuard<'static, Rack> {
    lock(&RACK)
}

/// 惰性清扫：库存里过期通道直接弃置（Drop 即断连）；在外通道不清。
fn sweep(g: &mut Rack) {
    let now = Instant::now();
    for bucket in g.stock.values_mut() {
        bucket.retain(|c| now.duration_since(c.touched) < Duration::from_secs(IDLE_SECS));
    }
    g.stock.retain(|_, v| !v.is_empty());
}

fn alive_count(g: &Rack) -> usize {
    g.stock.values().map(|v| v.len()).sum::<usize>()
        + g.handed.values().sum::<usize>()
        + g.dialing.values().sum::<usize>()
}

fn stock_ip_count(g: &Rack, ip: &str) -> usize {
    g.dialing.get(ip).copied().unwrap_or(0)
        + g.stock.values().flatten().filter(|c| c.ip == ip).count()
}

fn head_mut<'a>(g: &'a mut Rack, key: &str, source: &str) -> &'a mut SourceHead {
    g.heads.entry(key.to_string()).or_default().entry(source.to_string()).or_default()
}

/// 拨号成绩回写列头：锁定 IP、建连估计（近期滑动平均，权重 0.25）。
fn note_dial(key: &str, source: &str, ip: &str, dur: Duration) {
    let mut g = rlock();
    let h = head_mut(&mut g, key, source);
    h.ip = ip.to_string();
    h.dial_est = Some(match h.dial_est {
        Some(old) => old.mul_f64(0.75) + dur.mul_f64(0.25),
        None => dur,
    });
}

/// 派活成绩回写列头历史平均速度（带衰减，权重 0.25）。
fn note_hist_speed(key: &str, source: &str, bps: u64) {
    let mut g = rlock();
    let h = head_mut(&mut g, key, source);
    let sample = SpeedSample { bps, at: Instant::now() };
    h.hist_speed = Some(match h.hist_speed {
        Some(old) if old.fresh() => SpeedSample {
            bps: (old.effective() * 3 / 4) + (bps * 1 / 4),
            at: Instant::now(),
        },
        _ => sample,
    });
}
impl SpeedSample {
    fn fresh(&self) -> bool {
        self.at.elapsed() < SPEED_DECAY
    }
}

/// 给拨成的通道发号（镜像腿用；直连腿在 borrow 内部发号）。
pub(crate) fn new_channel(name: Option<String>, ip: String, up: H1Upstream, birth: Option<Duration>) -> Channel {
    let mut g = rlock();
    let id = g.next_id;
    g.next_id = g.next_id.wrapping_add(1);
    Channel::new(id, name, ip, up, birth)
}

/// 等价窗选源（纯逻辑）：ramps 需已按爬坡升序排好（None 殿后），返回应取
/// 的下标。窗 = 与队首爬坡差 ≤EQUIV_TOL 的前缀；窗内取历史发放最少的来源
/// （并列取爬坡序靠前的），保证每个来源提供的通道都被均衡消耗；全未测
/// 爬坡（补拨腿）视为全等价。
pub(crate) fn balanced_index(
    ramps: &[Option<Duration>],
    labels: &[&str],
    served: &HashMap<String, usize>,
) -> usize {
    let win = match ramps.first().copied().flatten() {
        Some(best) => ramps
            .iter()
            .take_while(|r| match *r {
                Some(d) => *d <= best + EQUIV_TOL,
                None => false,
            })
            .count()
            .max(1),
        None => ramps.len(),
    };
    let mut pick = 0usize;
    let mut min_served = usize::MAX;
    for i in 0..win {
        let n = served.get(labels[i]).copied().unwrap_or(0);
        if n < min_served {
            pick = i;
            min_served = n;
        }
    }
    pick
}

/// 选取前按爬坡重排（归栈插队尾会打乱序，None 爬坡殿后），再走等价窗选源。
fn pick_index(chans: &[Channel], served: &HashMap<String, usize>) -> usize {
    let mut order: Vec<usize> = (0..chans.len()).collect();
    order.sort_by(|&a, &b| match (chans[a].ramp, chans[b].ramp) {
        (Some(x), Some(y)) => x.cmp(&y).then(a.cmp(&b)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(&b),
    });
    let ramps: Vec<Option<Duration>> = order.iter().map(|&i| chans[i].ramp).collect();
    let labels: Vec<&str> = order.iter().map(|&i| chans[i].label()).collect();
    order[balanced_index(&ramps, &labels, served)]
}

/// 领 n 条：爬坡序 + 等价窗内来源均衡；只吃库存，空了交空（拨号走 borrow）。
pub(crate) fn take(key: &str, n: usize) -> Vec<Channel> {
    let mut g = rlock();
    sweep(&mut g);
    let served: HashMap<String, usize> = g
        .heads
        .get(key)
        .map(|m| m.iter().map(|(k, h)| (k.clone(), h.served)).collect())
        .unwrap_or_default();
    let mut out = Vec::new();
    for _ in 0..n {
        let Some(bucket) = g.stock.get_mut(key) else { break };
        if bucket.is_empty() {
            break;
        }
        let idx = pick_index(bucket, &served);
        let c = bucket.remove(idx);
        g.heads
            .entry(key.to_string())
            .or_default()
            .entry(c.label().to_string())
            .or_default()
            .served += 1;
        *g.handed.entry(key.to_string()).or_default() += 1;
        out.push(c);
    }
    out
}

/// 整批入账（rally 产出）：爬坡序保留，超上限的富余通道直接弃置。
pub(crate) fn put(key: &str, chans: Vec<Channel>) {
    let mut g = rlock();
    sweep(&mut g);
    let room = TOTAL_CAP.saturating_sub(alive_count(&g));
    let bucket = g.stock.entry(key.to_string()).or_default();
    for c in chans.into_iter().take(room) {
        bucket.push(c);
    }
}

/// 归还：通道自然跑完、连接还活着，插到队尾待命；在外数 -1。
pub(crate) fn restock(key: &str, ch: Channel) {
    let mut g = rlock();
    sweep(&mut g);
    if let Some(n) = g.handed.get_mut(key) {
        *n = n.saturating_sub(1);
    }
    let room = TOTAL_CAP.saturating_sub(alive_count(&g));
    if room > 0 {
        g.stock.entry(key.to_string()).or_default().push(ch);
    }
}

/// 在外计数核销（失效/被切/被救援替换，通道本体由调用方 Drop 断连）。
pub(crate) fn retire(key: &str) {
    let mut g = rlock();
    if let Some(n) = g.handed.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            g.handed.remove(key);
        }
    }
}

/// topup 拨出并直接交付的通道记账（不在库存，记在外）。
pub(crate) fn note_borrowed(key: &str, n: usize) {
    if n == 0 {
        return;
    }
    let mut g = rlock();
    *g.handed.entry(key.to_string()).or_default() += n;
}

/// 在外通道数（topup 算预算用）。
pub(crate) fn borrowed_count(key: &str) -> usize {
    rlock().handed.get(key).copied().unwrap_or(0)
}

/// 非阻塞取一条闲通道（救援用）：库存空 = None，绝不拨号。
pub(crate) fn try_spare(key: &str) -> Option<Channel> {
    take(key, 1).into_iter().next()
}

/// 点名领：按编号精确取指定那条（ECT 赢家用），不在库存交 None。
pub(crate) fn take_by_id(key: &str, id: u64) -> Option<Channel> {
    let mut g = rlock();
    sweep(&mut g);
    let bucket = g.stock.get_mut(key)?;
    let idx = bucket.iter().position(|c| c.id == id)?;
    let c = bucket.remove(idx);
    *g.handed.entry(key.to_string()).or_default() += 1;
    Some(c)
}

/// 回写稳态速度到指定通道（片完成成绩）；顺带喂历史平均速度列头。
pub(crate) fn write_speed(key: &str, id: u64, bps: u64) -> bool {
    let mut g = rlock();
    let sample = SpeedSample { bps, at: Instant::now() };
    let source;
    {
        let bucket = match g.stock.get_mut(key) {
            Some(b) => b,
            None => return false,
        };
        let Some(c) = bucket.iter_mut().find(|c| c.id == id) else { return false };
        c.speed = Some(sample);
        c.touched = Instant::now();
        source = c.label().to_string();
    }
    let h = head_mut(&mut g, key, &source);
    h.hist_speed = Some(match h.hist_speed {
        Some(old) if old.fresh() => SpeedSample {
            bps: (old.effective() * 3 / 4) + (bps * 1 / 4),
            at: Instant::now(),
        },
        _ => sample,
    });
    true
}

/// 看货：按完整 URL 报矩阵快照——各来源列头 + 名下空闲通道成绩。
/// 来源集合 = 架上确有通道的来源 ∪ 记过列头的来源；缺席（既无通道也无列头）
/// 的来源不出现，不报虚假空列。刚拨成还没走过列头账的通道照样能看货。
pub(crate) fn snapshot(key: &str) -> Vec<SourceView> {
    let mut g = rlock();
    sweep(&mut g);
    let bucket = g.stock.get(key);
    // 先收集来源集合（有通道的 + 有列头的）。
    let mut sources: Vec<String> = Vec::new();
    if let Some(b) = bucket {
        for c in b {
            let s = c.label().to_string();
            if !sources.contains(&s) {
                sources.push(s);
            }
        }
    }
    if let Some(hs) = g.heads.get(key) {
        for s in hs.keys() {
            if !sources.contains(s) {
                sources.push(s.clone());
            }
        }
    }
    let mut out = Vec::new();
    for source in sources {
        let chans: Vec<(u64, Option<u64>, Option<u128>, Option<u128>)> = bucket
            .into_iter()
            .flatten()
            .filter(|c| c.label() == source)
            .map(|c| (c.id, c.speed_bps(), c.ramp.map(|d| d.as_millis()), c.birth.map(|d| d.as_millis())))
            .collect();
        let h = g.heads.get(key).and_then(|m| m.get(&source));
        out.push(SourceView {
            locked_ip: h.map(|x| x.ip.clone()).unwrap_or_default(),
            dial_est_ms: h.and_then(|x| x.dial_est.map(|d| d.as_millis())),
            hist_bps: h.and_then(|x| x.hist_bps()),
            source,
            chans,
        });
    }
    out.sort_by(|a, b| a.source.cmp(&b.source));
    out
}

/// 拨号原语：直连 h1.1，按 IP 轮转、单 IP 单腿互斥、TCP 死亡退避，窗到点收多少算多少。
/// 只拨号、不入账（入账由 put/note_borrowed 决定）；建连成绩回写列头；返回带身份的通道。
pub(crate) async fn borrow(key: &str, host: &str, want: usize, window: Duration, log: &LogFn) -> Vec<Channel> {
    let mut out: Vec<Channel> = Vec::new();
    // ① 名额规划：候选滤死亡冷却与信封行，按 IP 轮转，单 IP/总量双双卡死顶；先预留防超订。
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
                        if *n == 0 { g.dialing.remove(&ip); }
                    }
                    let id = g.next_id;
                    g.next_id = g.next_id.wrapping_add(1);
                    out.push(Channel::new(id, None, ip, up, Some(dt)));
                }
                Err((ip, why)) => {
                    let mut g = rlock();
                    if let Some(n) = g.dialing.get_mut(&ip) {
                        *n = n.saturating_sub(1);
                        if *n == 0 { g.dialing.remove(&ip); }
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
                    if *n == 0 { g.dialing.remove(ip); }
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
