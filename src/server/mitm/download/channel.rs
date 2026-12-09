//! 流字典：来源工厂 + 流记录 + 全局注册表，只有主流程能创建/删除/掐断。
//! 这里只管流与测速记账（代次、速度序列、失败计数）；
//! 段区间与写盘游标的唯一真值在 ledger.rs，本地不存第二份。
//!
//! 连接归池子按来源 IP 共享（池内一条、闲置焚毁、断开自摘）；流记录不攥连接句柄，
//! 发请求时才按来源 IP 从池子现取一份句柄开流，用完即弃、不独占。
//! 一条流出错只弃这条流，不摘池连接——其他流照用同一条连接。

use crate::server::protocol::BoxBody;
use std::collections::VecDeque;
use std::fs::File;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// 速度序列长度（每 500ms 一个平滑值，超长淘汰最旧）。
pub(crate) const SPEED_SERIES_LEN: usize = 16;

/// 一条通道的全部状态：主循环独占读帧、写盘、记账，无任何子任务。
/// 连接、文件、响应体都在这里；段区间与写盘游标不存这里——
/// 每帧向账本要边界（holder_span），写多少账本进多少（written），
/// 切尾/扩容只是账本里改一个数，不存在第二份可漂移的状态。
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
    /// 首片 n0（仅赢家首条通道）。
    pub(crate) head_bytes: Option<u64>,
    /// 每时刻平滑速度，最新在尾，外部一律取最新。
    pub(crate) speeds: VecDeque<f64>,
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

impl ChanRec {
    /// 速度对外一律取序列最新值（无样本 = 0，不参与派发候选）。
    pub(crate) fn rate(&self) -> f64 {
        self.speeds.back().copied().unwrap_or(0.0)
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
        head_bytes: None,
        speeds: VecDeque::new(),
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
        let rate = g.rate();
        if rate > 0.0 {
            reg.sources[si].last_rate = rate;
        }
        if let Some(t) = g.ttfb_ms {
            reg.sources[si].ramp_ms = t;
        }
    }
    reg.kill(id);
}

/// 首字节判定（可单测）。
pub(crate) fn first_byte_ttfb(
    ttfb_ms: Option<u64>,
    delta: u64,
    given: Option<Instant>,
    now: Instant,
) -> (Option<u64>, bool) {
    if ttfb_ms.is_none() && delta > 0 {
        if let Some(g) = given {
            return (Some(now.saturating_duration_since(g).as_millis() as u64), true);
        }
    }
    (ttfb_ms, false)
}

/// 速度采样（可单测）。
pub(crate) fn sample_speed(
    speeds: &VecDeque<f64>,
    delta: u64,
    ever_out: bool,
    zero_streak: u32,
) -> (f64, bool, u32) {
    let inst = delta as f64 * 2.0;
    let prev = speeds.back().copied().unwrap_or(0.0);
    let smooth = prev * 0.6 + inst * 0.4;
    let stall = ever_out && delta == 0;
    let new_streak = if stall { zero_streak + 1 } else { 0 };
    (smooth, stall && zero_streak == 0, new_streak)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_meter.rs"]
mod meter_tests;
