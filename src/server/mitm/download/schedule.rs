//! 段账本 + 调度公式（纯逻辑，不碰网不碰盘，可单测）。
//! 三步模型：起步均分 → 修正切尾（水位填充）→ 扩容到 K；切下的尾巴经队列交接。
//!
//! 单写者原则：一段任一时刻只有一个通道在写。切尾 = 主循环把该通道的 end
//! 原子量下调，通道每帧自查、流到新 end 自停（多写的帧尾截掉），尾巴
//! `[新end, 旧end)` 入队归别的通道——从构造上不存在并发写，也不需要认领协议。

/// 修正滞回：通道 ect 超过水位这么多倍才切（防均衡点附近抖动）。
pub const HYSTERESIS: f64 = 1.3;

/// 一段连续区间 [start, end)，队列交接单位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

/// 起步均分：剩余 [head, total) 切成 n 段等长（末段带零头吃到 total）。
/// 剩余不足 n 段时退化为一段。
pub fn deal_spans(head: u64, total: u64, n: u32) -> Vec<Span> {
    let n = n.max(1) as u64;
    let remaining = total.saturating_sub(head);
    if remaining == 0 {
        return Vec::new();
    }
    let s = remaining / n;
    let mut out = Vec::new();
    let mut start = head;
    for i in 0..n {
        let end = if i + 1 == n { total } else { start + s };
        if end > start {
            out.push(Span { start, end });
        }
        start = end;
    }
    out
}

/// 修正候选：通道的调度快照。
pub struct ChanView {
    pub id: u32,
    /// 窗口实际产出速率（字节/秒）。
    pub speed: f64,
    /// 持有段剩余。
    pub remain: u64,
    /// 游标（切点基准）。
    pub pos: u64,
}

/// 修正切尾（水位模型）：全体通道 ect = 在途÷速度，归一到同一完工时刻
/// `水位 = 总剩余 ÷ 总速度`。某通道 ect > 水位×滞回 → 切到 `pos + 水位×速度`，
/// 只留自己水位那一份，尾巴交出去。慢通道按速度占比自然缩到极小份——
/// 任何大小照切，不存在字节下限：字节数全部由 (启动延迟)×速度 推导。
/// 返回 (通道 id, 新 end)。total_remaining = 无主尾巴 + Σ(各通道 end−pos)。
pub fn plan_cuts(cands: &[ChanView], total_remaining: u64) -> Vec<(u32, u64)> {
    let sum_v: f64 = cands.iter().map(|c| c.speed).filter(|v| *v > 0.0).sum();
    if sum_v <= 0.0 {
        return Vec::new();
    }
    let waterline = total_remaining as f64 / sum_v;
    cands
        .iter()
        .filter(|c| c.speed > 0.0)
        .filter_map(|c| {
            let ect = c.remain as f64 / c.speed;
            if ect > waterline * HYSTERESIS {
                Some((c.id, c.pos + (waterline * c.speed) as u64))
            } else {
                None
            }
        })
        .collect()
}

/// 派发裁决：一块活给谁。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assignee {
    /// 交给这条空闲通道。
    Chan(u32),
    /// 在这个源上新建通道来接。
    Build(usize),
    /// 没有值得动手的候选：留给忙碌通道跑完自然接（隐式排队）。
    Queue,
}

/// 派发公式：空闲通道、建连候选、忙碌通道（排队）三方比 ect，最小者胜；
/// 空闲/建连赢了就当场指派/建新通道；忙碌赢了不产生动作——尾巴留在账本，
/// 等它跑完的同一唤醒里自然接走（隐式排队），期间有更优候选出现可改派。
/// ect = 块÷速度 + 爬坡；建连候选再加拨号；忙碌通道已在途、爬坡记 0，
/// ect = (块+在途)÷速度。无速度样本的候选不参与（不用假速度）；全无样本返回 None。
///
/// `idle`: (通道 id, 该通道 ewma 速度, 其源 ramp_ms)
/// `build`: (源下标, 该源估速, 其源 ramp_ms, 其源 dial_ms)
/// `busy`: (通道 id, 该通道 ewma 速度, 其在途剩余)
pub fn plan_dispatch(
    piece: u64,
    idle: &[(u32, f64, u64)],
    build: &[(usize, f64, u64, u64)],
    busy: &[(u32, f64, u64)],
) -> Option<Assignee> {
    let p = piece as f64;
    let mut best: Option<(Assignee, f64)> = None;
    for &(id, v, ramp) in idle {
        if v <= 0.0 {
            continue;
        }
        let ect = p / v + ramp as f64 / 1000.0;
        if best.as_ref().is_none_or(|(_, b)| ect < *b) {
            best = Some((Assignee::Chan(id), ect));
        }
    }
    for &(si, v, ramp, dial) in build {
        if v <= 0.0 {
            continue;
        }
        let ect = p / v + (ramp + dial) as f64 / 1000.0;
        if best.as_ref().is_none_or(|(_, b)| ect < *b) {
            best = Some((Assignee::Build(si), ect));
        }
    }
    for &(_id, v, remain) in busy {
        if v <= 0.0 {
            continue;
        }
        let ect = (p + remain as f64) / v;
        if best.as_ref().is_none_or(|(_, b)| ect < *b) {
            best = Some((Assignee::Queue, ect));
        }
    }
    best.map(|(a, _)| a)
}

/// 扩容地板：尾巴至少要值一个新连接的启动成本——(拨号+爬坡)×速度。
/// 拨号/爬坡是毫秒，先折成秒再乘速度。低于这个数的活，
/// 新连接还没产出就吃完了，不值一次握手。
pub fn expand_min_remain(dial_ms: u64, ramp_ms: u64, speed: f64) -> u64 {
    ((dial_ms + ramp_ms) as f64 / 1000.0 * speed) as u64
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_span.rs"]
mod span_tests;
