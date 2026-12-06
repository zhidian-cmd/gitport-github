//! 调度纯逻辑：ect 计算、四种切法试算、选最优。
//! 不碰网络、不碰盘，只吃快照算数，便于单测。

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

/// 补拨一条新通道的 ect：片 / 同源均速 + 爬坡 + 建连。
pub fn ect_new(avg_speed: f64, ramp_ms: u64, dial_ms: u64, piece: u64) -> f64 {
    piece as f64 / avg_speed.max(1.0) + (ramp_ms + dial_ms) as f64 / 1000.0
}

/// 切法。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    /// 均分：剩余按通道数均分。
    Even,
    /// 按速度比例：快的多分。
    BySpeed,
    /// ect 贪心：逐片给加上后 ect 最小的通道。
    EctGreedy,
    /// 切更细：片数 = 通道数×2，让 ect 贪心更灵活。
    Finer,
}

/// 四种切法试算：返回总 ect 最小的策略、预计总秒数、每种策略的切片边界。
pub fn best_strategy(chans: &[Snap], remaining: u64) -> (Strategy, f64, Vec<Chunk>) {
    let n = chans.len().max(1);
    let mut best = (Strategy::Even, f64::MAX, Vec::new());
    for st in [
        Strategy::Even,
        Strategy::BySpeed,
        Strategy::EctGreedy,
        Strategy::Finer,
    ] {
        let (secs, chunks) = estimate(st, chans, remaining, n);
        if secs < best.1 {
            best = (st, secs, chunks);
        }
    }
    best
}

/// 估算某切法的总完成秒数，并给出切片边界（从当前位置起，起点由调用方平移）。
fn estimate(st: Strategy, chans: &[Snap], remaining: u64, n: usize) -> (f64, Vec<Chunk>) {
    if remaining == 0 {
        return (0.0, Vec::new());
    }
    let total_speed: f64 = chans.iter().map(|c| c.speed.max(1.0)).sum();
    match st {
        Strategy::BySpeed => {
            // 按速度比例分，理想并行：总时间 = 剩余 / 总速度。
            let secs = remaining as f64 / total_speed.max(1.0);
            (secs, split_even(remaining, n))
        }
        Strategy::Even => {
            let pieces = split_even(remaining, n);
            let per = pieces[0].len();
            // 最慢通道跑它那份的时间。
            let secs = chans
                .iter()
                .map(|c| per as f64 / c.speed.max(1.0))
                .fold(0.0, f64::max);
            (secs, pieces)
        }
        Strategy::EctGreedy => {
            let pieces = split_even(remaining, n);
            let secs = greedy_secs(chans, &pieces);
            (secs, pieces)
        }
        Strategy::Finer => {
            let pieces = split_even(remaining, n * 2);
            let secs = greedy_secs(chans, &pieces);
            (secs, pieces)
        }
    }
}

/// 把 remaining 均分成 k 片（起点从 0 计，调用方平移）。
fn split_even(remaining: u64, k: usize) -> Vec<Chunk> {
    let k = k.max(1) as u64;
    let mut out = Vec::with_capacity(k as usize);
    let base = remaining / k;
    let extra = remaining % k;
    let mut at = 0u64;
    for i in 0..k {
        let len = base + if i < extra { 1 } else { 0 };
        out.push(Chunk {
            start: at,
            end: at + len,
        });
        at += len;
    }
    out
}

/// ect 贪心模拟：逐片给"加上后 ect 最小"的通道，返回最大累计秒数。
fn greedy_secs(chans: &[Snap], pieces: &[Chunk]) -> f64 {
    // 每个通道的累计秒数，初值 = 当前 ect。
    let mut acc: Vec<f64> = chans.iter().map(current_ect).collect();
    for p in pieces {
        // 选加上这片后 acc 最小的通道。
        let mut best_i = 0usize;
        let mut best_v = f64::MAX;
        for (i, c) in chans.iter().enumerate() {
            let v = acc[i] + p.len() as f64 / c.speed.max(1.0);
            if v < best_v {
                best_v = v;
                best_i = i;
            }
        }
        acc[best_i] = best_v;
    }
    acc.into_iter().fold(0.0, f64::max)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_schedule.rs"]
mod tests;
