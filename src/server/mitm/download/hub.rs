//! 数据中枢机器人（听通道池调令）：通道微观物理量账本 v5，全原子无锁。
//!
//! 池喂每一帧，这里管平滑速度、包间隔、停滞、500ms 结算方差（振荡率）。
//! 独立可编译（只依赖 std）：`tests/probe_logic_test.rs` 以 `#[path]` 引入独立验收，
//! 同时被 pool.rs 的 ChannelState 内嵌为通道字典的 hub 字段。
//!
//! 并发口径：多条流的帧到达与结算拍会并发读-改-写，偶发互相覆盖属良性
//! ——输家样本被丢、EMA 滞后一拍；字节与区间正确性不经过这里。

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

/// 动态阈值下限（ms）。
const MIN_THRESHOLD_MS: f64 = 300.0;
/// 动态阈值相对基线的倍数。
const THRESHOLD_FACTOR: f64 = 5.0;
/// 基线间隔初值（ms）。
const INIT_AVG_GAP_MS: f64 = 100.0;
/// 速度 EWMA 权重：新样本只占 2 成，速度连续变化不跳变。
const SPEED_ALPHA: f64 = 0.2;
/// 基线间隔 EMA 权重。
const GAP_ALPHA: f64 = 0.25;
/// 间隔下限（ms），杜绝除零。
const MIN_GAP_MS: f64 = 1.0;
/// 结算样本均值权重（μ_t = μ + α·d）。
const SETTLE_ALPHA: f64 = 0.2;
/// 结算方差权重（var = var×(1−β) + d²×β）。
const SETTLE_BETA: f64 = 0.15;
/// 振荡惩罚系数：惩罚 = 1 + K×CV。
const VOL_K: f64 = 1.5;
/// CV 封顶：惩罚最高 1 + K×2 = 4，防一个坏样本把通道打入冷宫。
const CV_CAP: f64 = 2.0;
/// 结算节奏：每通道至多 500ms 一个样本。
const SETTLE_EVERY_US: u64 = 500_000;

/// 一次注入的结果。
#[allow(dead_code)] // is_frozen 供独立验收与后续面板读；生产喂帧方暂不读。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameResult {
    pub is_frozen: bool,
    /// Byte/ms
    pub current_speed: f64,
}

/// 单通道微观物理量账本：全原子，无锁，不存历史帧。
pub struct HubLedger {
    epoch: Instant,
    /// 平滑速度 Byte/ms（f64 bits）。
    speed: AtomicU64,
    /// 基线包间隔 ms（f64 bits）。
    avg_gap: AtomicU64,
    /// 已收到过首帧（哨兵与"时刻 0"解耦，防首帧恰在 epoch 处被当成没帧）。
    seen: AtomicBool,
    /// 上一帧到达时刻（距 epoch 纳秒）：纳秒精度进 f64 毫秒，亚毫秒间隔不被截断。
    last_ns: AtomicU64,
    /// 累计字节。
    total: AtomicU64,
    /// 连续停滞计数。
    stalls: AtomicU32,
    /// 500ms 结算：速度样本均值（f64 bits）。
    mean: AtomicU64,
    /// 500ms 结算：EWMV 方差（(B/ms)² bits）。
    var: AtomicU64,
    /// 已结算样本数。
    settled: AtomicU32,
    /// 上次结算时刻（距 epoch 微秒）：结算节奏账本自管，并发多少个请求也至多 500ms 一个样本。
    settle_last_us: AtomicU64,
}

impl Default for HubLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl HubLedger {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            speed: AtomicU64::new(0),
            avg_gap: AtomicU64::new(INIT_AVG_GAP_MS.to_bits()),
            seen: AtomicBool::new(false),
            last_ns: AtomicU64::new(0),
            total: AtomicU64::new(0),
            stalls: AtomicU32::new(0),
            mean: AtomicU64::new(0),
            var: AtomicU64::new(0),
            settled: AtomicU32::new(0),
            settle_last_us: AtomicU64::new(0),
        }
    }

    fn now_ns(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_nanos() as u64
    }

    /// 距上一包的微秒数：随时间自己上涨，收到新帧即归零重计。
    #[allow(dead_code)] // 字典读数（方案文档：下一个包到达时间），UI 接入前先备着。
    pub fn gap_us(&self, now: Instant) -> u64 {
        if !self.seen.load(Ordering::Relaxed) {
            return 0;
        }
        self.now_ns(now).saturating_sub(self.last_ns.load(Ordering::Relaxed)) / 1_000
    }

    /// 核心输入点：注入一次数据到达（池的守卫逐帧调，时钟实时）。
    pub fn record_frame(&self, size: u64) -> FrameResult {
        self.record_frame_at(size, Instant::now(), 0, false)
    }

    /// 核心输入点：注入一次数据到达（验收测试可注入时钟与首包语义）。
    ///
    /// * `ramp_ms` —— 首字节耗时，只在首包即尾包（is_eof）时用于算均速
    /// * `is_eof`  —— 本次数据是否意味着流结束
    pub fn record_frame_at(
        &self,
        size: u64,
        now: Instant,
        ramp_ms: u64,
        is_eof: bool,
    ) -> FrameResult {
        let ns = self.now_ns(now);
        if !self.seen.load(Ordering::Relaxed) {
            // 首包：只有一个时间点，没有"间隔"可言。
            self.seen.store(true, Ordering::Relaxed);
            self.last_ns.store(ns, Ordering::Relaxed);
            self.total.fetch_add(size, Ordering::Relaxed);
            let speed = if is_eof {
                // 小文件：首包即尾包，用"字节 / 爬坡"算均速。
                size as f64 / ramp_ms.max(1) as f64
            } else {
                // 大文件首包：速度记 0，老老实实等第二包。
                0.0
            };
            self.speed.store(speed.to_bits(), Ordering::Relaxed);
            return FrameResult {
                is_frozen: false,
                current_speed: speed,
            };
        }
        // 纳秒精度换毫秒（地板 1ms）：1.8ms 不被截成 1ms 虚高瞬时速度，
        // 同一批到达（gap≈0）的帧照样被地板兜住，不冒更离谱的尖峰。
        let gap_ms = (ns.saturating_sub(self.last_ns.load(Ordering::Relaxed))) as f64 / 1_000_000.0;
        let gap_ms = gap_ms.max(MIN_GAP_MS);
        let instant = size as f64 / gap_ms;
        let old = f64::from_bits(self.speed.load(Ordering::Relaxed));
        let speed = old * (1.0 - SPEED_ALPHA) + instant * SPEED_ALPHA;
        self.speed.store(speed.to_bits(), Ordering::Relaxed);
        self.last_ns.store(ns, Ordering::Relaxed);
        self.total.fetch_add(size, Ordering::Relaxed);

        // 冻结检测：停滞样本不进基线，否则阈值被自己的异常值抬高，报警器再也不会响。
        let avg = f64::from_bits(self.avg_gap.load(Ordering::Relaxed));
        let threshold = (avg * THRESHOLD_FACTOR).max(MIN_THRESHOLD_MS);
        if gap_ms > threshold {
            self.stalls.fetch_add(1, Ordering::Relaxed);
        } else {
            self.stalls.store(0, Ordering::Relaxed);
            let next = avg * (1.0 - GAP_ALPHA) + gap_ms * GAP_ALPHA;
            self.avg_gap.store(next.to_bits(), Ordering::Relaxed);
        }
        FrameResult {
            is_frozen: self.stalls.load(Ordering::Relaxed) >= 2,
            current_speed: speed,
        }
    }

    /// 累计接收字节（只读）。
    #[allow(dead_code)] // 面板读数，独立验收测试在读。
    pub fn total_bytes(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// 500ms 结算：取当前平滑速度当样本，EWMV 递推。速度为 0（没流量）不取样。
    /// 返回是否落了一个样本。
    pub fn settle(&self) -> bool {
        let v = f64::from_bits(self.speed.load(Ordering::Relaxed));
        if v <= 0.0 {
            return false;
        }
        self.settle_inner(v)
    }

    /// 500ms 结算（池调令入口，节奏账本自管）：并发多少个驱动循环来叫，
    /// 每通道至多 500ms 落一个样本——EWMV 的时间常数不被并发请求搅乱。
    /// stalled=true = 有在途流但 1s 没收到帧——体流装死，这窗样本记 0。
    pub fn settle_stalled_if_due(&self, stalled: bool) -> bool {
        let now_us = self.epoch.elapsed().as_micros() as u64;
        let last = self.settle_last_us.load(Ordering::Relaxed);
        // last==0 = 从未结算，立即到期；存值强制 ≥1，哨兵与"时刻 0"解耦。
        if last != 0 && now_us.saturating_sub(last) < SETTLE_EVERY_US {
            return false;
        }
        self.settle_last_us.store(now_us.max(1), Ordering::Relaxed);
        if stalled {
            self.settle_inner(0.0)
        } else {
            self.settle()
        }
    }

    fn settle_inner(&self, v: f64) -> bool {
        let n = self.settled.load(Ordering::Relaxed);
        self.settled.store(n.saturating_add(1), Ordering::Relaxed);
        if n == 0 {
            // 首样直入：均值立住，方差从零起算（下一窗起才有振荡信息）。
            self.mean.store(v.to_bits(), Ordering::Relaxed);
            self.var.store(0.0f64.to_bits(), Ordering::Relaxed);
            return true;
        }
        let mu = f64::from_bits(self.mean.load(Ordering::Relaxed));
        let d = v - mu;
        self.mean
            .store((mu + SETTLE_ALPHA * d).to_bits(), Ordering::Relaxed);
        let old_var = f64::from_bits(self.var.load(Ordering::Relaxed));
        self.var
            .store((old_var * (1.0 - SETTLE_BETA) + d * d * SETTLE_BETA).to_bits(), Ordering::Relaxed);
        true
    }

    /// 仅测试：直接注入结算样本（生产路径 settle() 从实时速度取数）。
    #[cfg(test)]
    pub fn settle_sample(&self, v: f64) -> bool {
        self.settle_inner(v)
    }

    /// 振荡惩罚 = 1 + K×CV（CV 封顶 2，惩罚封顶 4）。
    /// 结算样本不足 2（整条通道刚起跑的第一窗）恒 1——500ms 后数据才准的信任门槛。
    pub fn penalty(&self) -> f64 {
        if self.settled.load(Ordering::Relaxed) < 2 {
            return 1.0;
        }
        let mu = f64::from_bits(self.mean.load(Ordering::Relaxed));
        if mu <= 0.0 {
            return 1.0;
        }
        let sigma = f64::from_bits(self.var.load(Ordering::Relaxed)).sqrt();
        let cv = (sigma / mu).min(CV_CAP);
        1.0 + VOL_K * cv
    }
}
