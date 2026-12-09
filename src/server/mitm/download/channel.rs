//! 通道字典：来源工厂 + 通道记录 + 全局注册表，只有主流程能创建/删除/掐断。
//! 这里只管流与测速记账（流句柄、代次、速度序列、失败计数）；
//! 段区间与写盘游标的唯一真值在 ledger.rs，本地不存第二份。
//!
//! h2 形态：连接本体（H2Link）挂工厂，每源一条；通道记录只持发送句柄克隆
//! （= 连接上的一条流）。通道死了连接不死（活流照跑），工厂 Drop 才断连接。

use crate::robot::h2_channel::H2Link;
use crate::server::protocol::BoxBody;
use crate::util::LogFn;
use hyper::client::conn::http2::SendRequest;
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
    /// 流句柄（所属工厂连接上的克隆，可发 Range 开流）；None = 待克隆/待拨。
    pub(crate) conn: Option<SendRequest<BoxBody>>,
    /// 当前正在读的响应体；None = 空闲/重连中。
    pub(crate) body: Option<hyper::body::Incoming>,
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

/// 一个来源工厂（镜像/直连）：持有一条 h2 连接 + 一组通道记录（流）。
pub(crate) struct Factory {
    pub(crate) label: String,
    pub(crate) dial_host: String,
    pub(crate) url: String,
    pub(crate) ip: String,
    /// 探测实测：建连毫秒 / 首字节爬坡毫秒（派发公式的建连+爬坡项）。
    pub(crate) dial_ms: u64,
    pub(crate) ramp_ms: u64,
    /// 活 h2 连接（每源一条，通道在上面开流）；None = 无连接，可拨。
    pub(crate) link: Option<H2Link>,
    /// 拨号在途：拨号者通道 id（防同源并发双拨；拨号者死则随之清除）。
    pub(crate) dialing: Option<u32>,
    /// 本轮扩容已新建流数（防堆叠：建流估速按 1+n 递减，expand 每轮清零）。
    pub(crate) built_round: u32,
    /// 连续失败次数（超过上限不再给它加通道）。
    pub(crate) fail_count: u32,
    /// 该源的通道字典：全局 id → 共享记录。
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
    /// 彻底删除一条通道记录（连接随 drop 关闭）。
    pub(crate) fn kill(&mut self, id: u32) {
        for s in &mut self.sources {
            if let Some(pos) = s.chans.iter().position(|c| c.lock().unwrap().id == id) {
                s.chans.remove(pos);
                return;
            }
        }
    }
}

/// 新建通道记录（无子任务）：工厂有活连接就当场克隆流句柄，没有则由 pump_span 拨/等。
pub(crate) fn spawn_chan(reg: &mut Registry, src: usize, log: &LogFn) -> u32 {
    let (label, dial_host, url, ip, conn) = {
        let s = &reg.sources[src];
        let conn = s.link.as_ref().map(|l| l.tx.clone());
        (s.label.clone(), s.dial_host.clone(), s.url.clone(), s.ip.clone(), conn)
    };
    let id = reg.alloc_id();
    reg.sources[src].chans.push(Arc::new(Mutex::new(ChanRec {
        id,
        src,
        label: label.clone(),
        conn,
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
    (log)(&format!("[下载器] 新建通道 {} (ip {})", label, ip));
    id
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
