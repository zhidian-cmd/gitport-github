//! h1.1 通道架：download 自家的 h1.1 闲置通道管家。
//!
//! 账本自持（原池子无 h1.1 概念后，归属/上限的账全在这里）：
//!   · 库存按 host 分桶记闲置通道（ip + 连接 + 入库时刻），借/还；完璧归架
//!     的通道下次同 host 借用秒领，省一次拨号钱；
//!   · 活跃数（库存 + 外借）死顶——单 IP 至多 32 条、全架总顶 128 条，上限
//!     是保险丝不是日常水位；githubassets 四 IP 轮着摊；
//!   · 闲置超时借/还时惰性回收，无常驻清扫任务；
//!   · 拨号接手原池子的 h1.1 点名循环：公共簿记照喂（认领互斥同 IP 单腿、
//!     TCP 层死进死亡退避、游标成功驻留失败前移），多路并发拨，窗到点收多
//!     少算多少。机器人（拨号打手）保持无状态——给什么 IP 拨什么，库存与
//!     上限是本架自己的账。

use crate::pool::dial;
use crate::server::upstream::{self, H1Upstream};
use crate::util::{lock, LogFn};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// 单 IP 活跃通道死顶（库存 + 外借合计）。
const PER_IP_CAP: usize = 32;
/// 全架活跃通道总顶。
const TOTAL_CAP: usize = 128;
/// 闲置通道寿命：借/还时惰性清。
const IDLE_SECS: u64 = 90;

struct Entry {
    up: H1Upstream,
    ip: String,
    touched: Instant,
}

#[derive(Default)]
struct Rack {
    /// host → 闲置通道桶（连接与 host 绑定，跨 host 不复用）。
    stock: HashMap<String, Vec<Entry>>,
    /// ip → 外借中的通道数（库存不计，还回来转库存）。
    handed: HashMap<String, usize>,
}

static RACK: LazyLock<Mutex<Rack>> = LazyLock::new(|| Mutex::new(Rack::default()));

fn rlock() -> std::sync::MutexGuard<'static, Rack> {
    lock(&RACK)
}

/// 惰性清扫：库存里过期通道直接弃置（Drop 即断连）。
fn sweep(g: &mut Rack) {
    let now = Instant::now();
    for bucket in g.stock.values_mut() {
        bucket.retain(|e| now.duration_since(e.touched) < Duration::from_secs(IDLE_SECS));
    }
    g.stock.retain(|_, v| !v.is_empty());
}

/// 名额核销：某 IP 外借数 -1。
fn settle(g: &mut Rack, ip: &str) {
    if let Some(h) = g.handed.get_mut(ip) {
        *h = h.saturating_sub(1);
        if *h == 0 {
            g.handed.remove(ip);
        }
    }
}

/// 外借句柄。三种了断二选一：
///   · give_back——连接健康、响应体收净，完璧归架；
///   · detach——调用方接管连接所有权（门内下载通道），名额即刻核销；
///   · 直接 Drop——通道弃置断连并核销名额（错误路径）。
pub struct RackChan {
    host: String,
    ip: String,
    up: Option<H1Upstream>,
    settled: bool,
}

impl RackChan {
    /// 通道使用（h1.1 一次只跑一个请求）。
    pub(crate) fn upstream(&mut self) -> &mut H1Upstream {
        self.up.as_mut().expect("通道已交还/接管")
    }

    /// 完璧归架：下次借同 host 秒领。
    pub(crate) fn give_back(mut self) {
        let Some(up) = self.up.take() else { return };
        self.settled = true;
        let mut g = rlock();
        settle(&mut g, &self.ip);
        sweep(&mut g);
        g.stock
            .entry(self.host.clone())
            .or_default()
            .push(Entry { up, ip: self.ip.clone(), touched: Instant::now() });
    }

    /// 接管连接所有权（门内下载等长任务），架内名额即刻核销。
    pub(crate) fn detach(mut self) -> (String, H1Upstream) {
        let up = self.up.take().expect("通道已交还/接管");
        self.settled = true;
        let ip = self.ip.clone();
        let mut g = rlock();
        settle(&mut g, &ip);
        (ip, up)
    }
}

impl Drop for RackChan {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        self.up = None; // H1Upstream Drop 即通知驱动断 IO
        let mut g = rlock();
        settle(&mut g, &self.ip);
    }
}

/// 领通道：先领库存（陈货顺手清），缺的并发补拨（同 IP 单腿互斥、跨 IP 并行），
/// 窗到点/名单走完收多少算多少。超收的富余通道直接入库存。
pub(crate) async fn borrow(host: &str, want: usize, window: Duration, log: &LogFn) -> Vec<RackChan> {
    let mut out: Vec<RackChan> = Vec::new();
    // ① 清陈货 + 领库存（先摘后记账，避开守卫双重可变借用）。
    let mut taken: Vec<Entry> = Vec::new();
    {
        let mut g = rlock();
        sweep(&mut g);
        if let Some(bucket) = g.stock.get_mut(host) {
            while taken.len() < want && !bucket.is_empty() {
                taken.push(bucket.pop().expect("非空已查"));
            }
        }
    }
    if !taken.is_empty() {
        let mut g = rlock();
        for e in taken {
            *g.handed.entry(e.ip.clone()).or_default() += 1;
            out.push(RackChan {
                host: host.to_string(),
                ip: e.ip,
                up: Some(e.up),
                settled: false,
            });
        }
    }
    if out.len() >= want {
        return out;
    }

    // ② 补拨名额规划：候选滤死亡冷却与信封行（信封行不是 h1.1 架的菜），
    //    按 IP 轮转分摊，单 IP/总量双双卡死顶；名额先预留（防并发超订）。
    let need = want - out.len();
    let plan: Vec<String> = {
        let mut g = rlock();
        let cands = dial::dial_candidates(host);
        let total_alive: usize = g.stock.values().map(|v| v.len()).sum::<usize>()
            + g.handed.values().sum::<usize>();
        let mut per_ip: HashMap<String, usize> = HashMap::new();
        for (ip, n) in &g.handed {
            per_ip.insert(ip.clone(), *n);
        }
        for v in g.stock.values() {
            for e in v {
                *per_ip.entry(e.ip.clone()).or_default() += 1;
            }
        }
        let eligible: Vec<&crate::pool::route::NodeIp> = cands
            .iter()
            .filter(|c| {
                c.ech.is_none() && per_ip.get(&c.ip).copied().unwrap_or(0) < PER_IP_CAP
            })
            .collect();
        let mut plan = Vec::with_capacity(need);
        let mut i = 0usize;
        let spins_max = eligible.len() * (PER_IP_CAP + 1) + need;
        while plan.len() < need
            && !eligible.is_empty()
            && total_alive + plan.len() < TOTAL_CAP
            && i < spins_max
        {
            let c = eligible[i % eligible.len()];
            i += 1;
            let ip = c.ip.clone();
            let alive_now = per_ip.get(&ip).copied().unwrap_or(0)
                + plan.iter().filter(|p| *p == &ip).count();
            if alive_now >= PER_IP_CAP {
                continue; // 本 IP 顶满，轮下家
            }
            // 认领互斥（同 IP 全进程至多一条腿在拨，含 h2 机器人）：抢不到让位。
            if !dial::claim_dial(&ip) {
                continue;
            }
            *g.handed.entry(ip.clone()).or_default() += 1;
            plan.push(ip);
        }
        plan
    };
    if plan.len() < need {
        (log)(&format!(
            "[通道架] {host} 名额紧张/候选受限, 库存+补拨 {}/{}",
            out.len() + plan.len(),
            want
        ));
    }

    // ③ 并发拨（计划阶段已认领互斥，同 IP 单腿；拨号原语自带超时界，等待有界）。
    if !plan.is_empty() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(
            usize,
            Result<(String, H1Upstream), (String, String)>,
        )>(plan.len());
        for (slot, ip) in plan.iter().enumerate() {
            let tx = tx.clone();
            let host = host.to_string();
            let ip = ip.clone();
            tokio::spawn(async move {
                let t0 = Instant::now();
                let r = dial::dial_one_h1(&ip).await; // 全局闸门内 TCP+TLS(h1.1)
                dial::release_dial(&ip);
                let dt = t0.elapsed().as_millis();
                match r {
                    Ok(conn @ dial::Dialed::Tls(_)) => {
                        dial::cursor_note(&host, &ip, true); // 成功驻留游标+清退避
                        match upstream::h1_from_dialed(&host, conn).await {
                            Ok(up) => {
                                let _ = tx.send((slot, Ok((ip, up)))).await;
                            }
                            Err(e) => {
                                let _ = tx
                                    .send((slot, Err((ip, format!("h1 握手失败({e})")))))
                                    .await;
                            }
                        }
                    }
                    Ok(dial::Dialed::Plain(_)) => unreachable!("h1.1 拨号恒 Tls"),
                    Err(e) => {
                        dial::cursor_note(&host, &ip, false); // 失败前移游标
                        // TCP 层死（含握手超时）进死亡退避；TLS 拒谈不算死（同串发口径）。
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
                        let _ = tx.send((slot, Err((ip, format!("{e} ({dt}ms)"))))).await;
                    }
                }
            });
        }
        drop(tx);
        // 窗到点即收：未归槽位的名额当场核销（迟到的腿自灭，连接随发送失败丢弃）。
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
                Ok((ip, up)) => {
                    if out.len() < want {
                        out.push(RackChan {
                            host: host.to_string(),
                            ip,
                            up: Some(up),
                            settled: false,
                        });
                    } else {
                        // 超收富余：直接入库待命。
                        let mut g = rlock();
                        settle(&mut g, &ip);
                        sweep(&mut g);
                        g.stock.entry(host.to_string()).or_default().push(Entry {
                            up,
                            ip,
                            touched: Instant::now(),
                        });
                    }
                }
                Err((ip, why)) => {
                    let mut g = rlock();
                    settle(&mut g, &ip);
                    (log)(&format!("[通道架] {host} 拨 {ip} 失败({why})"));
                }
            }
        }
        // 未归槽位核销（迟到腿的连接随发送失败自弃）。
        for (slot, ip) in plan.iter().enumerate() {
            if !reported[slot] {
                let mut g = rlock();
                settle(&mut g, ip);
            }
        }
    }
    if out.len() < want {
        (log)(&format!(
            "[通道架] {host} 收 {} 条(要 {want}), 窗到点/名单走完",
            out.len()
        ));
    }
    out
}
