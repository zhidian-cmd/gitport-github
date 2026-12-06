//! 调度纯逻辑：ect 计算与全局 ect 估算。不碰网络、不碰盘，便于单测。
//!
//! 核心判据只有一个：全局 ect = 剩余字节 ÷ 各通道速度之和。
//! 每轮切掉 ect 最差的通道、试建最能拉低全局 ect 的新通道，直到不再下降。

/// 一个分片区间 [start, end)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub start: u64,
    pub end: u64,
}

impl Chunk {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

/// 一个通道的调度快照。
#[derive(Clone, Debug)]
pub struct Snap {
    /// 区间速度（字节/秒）。
    pub speed: f64,
    /// 是否在跑片。
    pub busy: bool,
    /// 在跑那片还剩多少字节没下完。
    pub remain: u64,
}

/// 当前 ect：手头未完成工作的预计秒数。空闲通道为 0。
pub fn current_ect(c: &Snap) -> f64 {
    if !c.busy {
        return 0.0;
    }
    c.remain as f64 / c.speed.max(1.0)
}

/// 给某通道再派一片后的 ect。
pub fn ect_after(c: &Snap, piece: u64) -> f64 {
    current_ect(c) + piece as f64 / c.speed.max(1.0)
}

/// 全局 ect：剩余字节 ÷ 各通道速度之和（无有效速度则为无穷大）。
pub fn global_ect(chans: &[Snap], remaining: u64) -> f64 {
    let total: f64 = chans.iter().filter(|c| c.speed > 0.0).map(|c| c.speed).sum();
    if total <= 0.0 {
        f64::MAX
    } else {
        remaining as f64 / total
    }
}

/// 加一条速度为 speed 的新通道后，全局 ect 变成多少（含建连+爬坡成本）。
#[allow(dead_code)]
pub fn global_ect_with_new(
    chans: &[Snap],
    remaining: u64,
    new_speed: f64,
    dial_ms: u64,
    ramp_ms: u64,
) -> f64 {
    let total: f64 = chans.iter().filter(|c| c.speed > 0.0).map(|c| c.speed).sum();
    let with_new = total + new_speed.max(1.0);
    remaining as f64 / with_new + (dial_ms + ramp_ms) as f64 / 1000.0
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_schedule.rs"]
mod tests;
