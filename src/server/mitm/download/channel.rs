//! 流字典（来源工厂+流记录+注册表，主流程独占）。只管流与测速记账；
//! 段区间/游标的唯一真值在 ledger.rs。连接归池子按 IP 共享，流不攥句柄、现取现用，
//! 出错只弃这条流、不摘连接（同源其他流照用）。

use crate::server::upstream::BoxBody;
use std::fs::File;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 一条流的状态（主流程独占读写，无子任务）。段区间/游标不存这里——每帧向账本要边界、
/// 写多少进多少，切尾/扩容只改账本，无第二份可漂移状态。
pub(crate) struct ChanRec {
    /// 全局 id（= 账本持有者 id），单调递增，删除后不复用。
    pub(crate) id: u32,
    /// 所属工厂下标。
    pub(crate) src: usize,
    pub(crate) label: String,
    /// 当前正在读的响应体；None = 空闲/重连中。
    pub(crate) body: Option<BoxBody>,
    /// 请求代次：每次发新请求 +1；在途结果代次不符即丢弃，防旧段数据写进新段。
    pub(crate) gen: u64,
    /// 当前段对应的分片文件（追加写，长度恒等于账本游标-起点）。
    pub(crate) file: Option<File>,
    /// 当前段的请求 URL 与 host（跟跳后可能变）。
    pub(crate) url: String,
    pub(crate) dial_host: String,
    /// 首字节到达（相对被给出时刻，毫秒）。
    pub(crate) ttfb_ms: Option<u64>,
    /// 被给出时刻（TTFB 基准）。
    pub(crate) given_at: Option<Instant>,
    /// 累计写入（UI 用）。
    pub(crate) written: u64,
    /// 本期已有产出（首字节等待期不计）。
    pub(crate) ever_out: bool,
    /// 连续零速采样数。
    pub(crate) zero_streak: u32,
    /// 上一拍的写盘位置（算速用）。
    pub(crate) last_pos: u64,
    /// 本段连续失败（建连/断流）；有进展即清零。
    pub(crate) failures: u32,
    /// 本段重连次数（僵尸判定用）。
    pub(crate) reconnects: u32,
    /// 本段拿到时刻（僵尸判定基准）。
    pub(crate) span_t0: Instant,
}

/// 稳态窗口最短时长（= 一拍 500ms）：未满一拍不出速度。
/// 否则首字节瞬间"产出÷ε"会出假尖峰，把修正/派发带沟里。
const MIN_STEADY_WINDOW: Duration = Duration::from_millis(500);

impl ChanRec {
    /// 距首字节的时长。首字节时刻 = given_at + ttfb_ms（on_frame 收首帧即记，逐帧真值）；
    /// 无首字节 = 0。
    fn since_first_byte(&self) -> Duration {
        match (self.given_at, self.ttfb_ms) {
            (Some(given), Some(t)) => Instant::now().duration_since(given + Duration::from_millis(t)),
            _ => Duration::ZERO,
        }
    }

    /// 速度对外 = 稳态实测：首字节后的累计产出 ÷ 距首字节时长。
    /// 产出取账本真值 written（逐帧维护），不依赖采样拍——流在两拍之间传完、
    /// 快镜像一拍内传完，都记得上。无首字节或窗口未满一拍 = 0，不参与派发候选；
    /// 停摆时 written 不涨、时长在涨，速度诚实衰减归零——没有任何估计尾巴。
    pub(crate) fn rate(&self) -> f64 {
        let elapsed = self.since_first_byte();
        if elapsed < MIN_STEADY_WINDOW {
            return 0.0;
        }
        self.written as f64 / elapsed.as_secs_f64()
    }

    /// 全生命周期稳态均值（完工结算用）：不受"未满一拍"限制——
    /// 快镜像一拍内传完整段，也要把真实速度留给源级估速供后续派发。
    pub(crate) fn lifetime_rate(&self) -> f64 {
        let secs = self.since_first_byte().as_secs_f64();
        if secs <= 0.0 {
            return 0.0;
        }
        self.written as f64 / secs
    }
}

/// 一个来源工厂（镜像/直连）：一组通道记录（流）+ 派发公式的源级参数。
/// 连接本体归池子（按 host 记账），工厂只认 host，取连接走 channel_for；不存 IP。
pub(crate) struct Factory {
    pub(crate) label: String,
    pub(crate) dial_host: String,
    pub(crate) url: String,
    /// 首字节爬坡毫秒（派发公式的爬坡项；仅首响应源有实测）。
    pub(crate) ramp_ms: u64,
    /// 本轮扩容已新建流数（防堆叠：建流估速按 1+n 递减，expand 每轮清零）。
    pub(crate) built_round: u32,
    /// 连续失败次数（超过上限不再给它加通道）。
    pub(crate) fail_count: u32,
    /// 源级速度样本：条目清掉时把最后速度留这里，估速跨条目延续。
    pub(crate) last_rate: f64,
    /// 源级累计落盘字节（条目清掉时结算进来）；UI 按来源显示，不随条目清掉回落。
    pub(crate) done_bytes: u64,
    /// 该源的在跑条目字典：全局 id → 共享记录（数据传完即清）。
    pub(crate) chans: Vec<Arc<Mutex<ChanRec>>>,
}

/// 大字典：来源工厂 + 嵌在其中的通道。只有主流程能创建/删除/掐断。
pub(crate) struct Registry {
    pub(crate) sources: Vec<Factory>,
    /// 全局通道 id 分配器，单调递增不复用。
    pub(crate) next_id: u32,
}

impl Registry {
    pub(crate) fn new(sources: Vec<Factory>) -> Self {
        Self { sources, next_id: 0 }
    }
    /// 在册通道数。
    pub(crate) fn len(&self) -> usize {
        self.sources.iter().map(|s| s.chans.len()).sum()
    }
    /// 按全局 id 找通道记录。
    pub(crate) fn find(&self, id: u32) -> Option<Arc<Mutex<ChanRec>>> {
        self.sources
            .iter()
            .flat_map(|s| s.chans.iter())
            .find(|c| c.lock().unwrap().id == id)
            .cloned()
    }
    /// 按 id 找，同时给出所属工厂下标。
    pub(crate) fn find_src(&self, id: u32) -> Option<(usize, Arc<Mutex<ChanRec>>)> {
        for (si, s) in self.sources.iter().enumerate() {
            for c in &s.chans {
                if c.lock().unwrap().id == id {
                    return Some((si, c.clone()));
                }
            }
        }
        None
    }
    /// 全部在册通道的共享记录快照。
    pub(crate) fn all(&self) -> Vec<Arc<Mutex<ChanRec>>> {
        self.sources
            .iter()
            .flat_map(|s| s.chans.iter())
            .cloned()
            .collect()
    }
    /// 分配一个全局 id。
    pub(crate) fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
    /// 彻底删除一条流记录（连接归池子，不受影响；在途响应体随 drop 关闭）。
    pub(crate) fn kill(&mut self, id: u32) {
        for s in &mut self.sources {
            if let Some(pos) = s.chans.iter().position(|c| c.lock().unwrap().id == id) {
                s.chans.remove(pos);
                return;
            }
        }
    }
}

/// 新建流记录（无子任务）：连接不随流存，pump_span 把 host 交给池子 channel_for 现取。
pub(crate) fn spawn_chan(reg: &mut Registry, src: usize) -> u32 {
    let (label, dial_host, url) = {
        let s = &reg.sources[src];
        (s.label.clone(), s.dial_host.clone(), s.url.clone())
    };
    let id = reg.alloc_id();
    reg.sources[src].chans.push(Arc::new(Mutex::new(ChanRec {
        id,
        src,
        label: label.clone(),
        body: None,
        gen: 0,
        file: None,
        url,
        dial_host,
        ttfb_ms: None,
        given_at: None,
        written: 0,
        ever_out: false,
        zero_streak: 0,
        last_pos: 0,
        failures: 0,
        reconnects: 0,
        span_t0: Instant::now(),
    })));
    id
}

/// 条目清账：数据传完（或弃传），条目移出在传字典；累计落盘、最后速度、
/// 最后实测爬坡结算给来源——来源级参数始终保持为最新实测。
/// 连接不碰（归池子），同源其他条目照用。
pub(crate) fn retire_chan(reg: &mut Registry, id: u32) {
    let Some((si, arc)) = reg.find_src(id) else { return };
    {
        let g = arc.lock().unwrap();
        reg.sources[si].done_bytes += g.written;
        // 完工结算走全生命周期均值（不受"未满一拍"限制）：快镜像也要留下真实速度。
        let rate = g.lifetime_rate();
        if rate > 0.0 {
            reg.sources[si].last_rate = rate;
        }
        if let Some(t) = g.ttfb_ms {
            reg.sources[si].ramp_ms = t;
        }
    }
    reg.kill(id);
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_meter.rs"]
mod meter_tests;
