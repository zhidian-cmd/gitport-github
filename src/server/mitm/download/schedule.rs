//! 段账本 + 调度公式（纯逻辑，不碰网不碰盘，可单测）。
//! 三步模型：起步均分 → 修正切尾（水位填充）→ 扩容到 K；切下的尾巴经队列交接。
//!
//! 单写者原则：一段任一时刻只有一个通道在写。切尾 = 主循环把该通道的 end
//! 原子量下调，通道每帧自查、流到新 end 自停（多写的帧尾截掉），尾巴
//! `[新end, 旧end)` 入队归别的通道——从构造上不存在并发写，也不需要认领协议。

/// 修正滞回：剩余量超过理想份额这么多倍才切（防均衡点附近抖动）。
pub const HYSTERESIS: f64 = 1.3;
/// 最小保留：理想份额低于此不切（切出的尾巴不值一个新请求+RTT）。
pub const MIN_KEEP: u64 = 256 * 1024;
/// 扩容切半的下限：剩余不足两倍 MIN_KEEP 的段不再切。
pub const MIN_SPAN: u64 = 256 * 1024;

/// 一段连续区间 [start, end)，队列交接单位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

impl Span {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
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
    /// EWMA 速度（字节/秒）。
    pub ewma: f64,
    pub pos: u64,
    pub end: u64,
}

/// 修正切尾：理想剩余 Rᵢ* = R·vᵢ/Σv（快通道多拿慢通道少拿，全场 ect 同时归一），
/// 剩余超 Rᵢ*×滞回 且 Rᵢ* ≥ MIN_KEEP 的通道切尾，切点 = pos + Rᵢ*。
/// 返回 (通道 id, 新 end)。total_remaining = 队列剩余 + Σ(各通道 end−pos)。
pub fn plan_cuts(cands: &[ChanView], total_remaining: u64) -> Vec<(u32, u64)> {
    let sum_v: f64 = cands.iter().map(|c| c.ewma).filter(|v| *v > 0.0).sum();
    if sum_v <= 0.0 {
        return Vec::new();
    }
    let r = total_remaining as f64;
    cands
        .iter()
        .filter(|c| c.ewma > 0.0)
        .filter_map(|c| {
            let remain = c.end.saturating_sub(c.pos) as f64;
            let ideal = r * c.ewma / sum_v;
            if remain > ideal * HYSTERESIS && ideal >= MIN_KEEP as f64 {
                Some((c.id, c.pos + ideal as u64))
            } else {
                None
            }
        })
        .collect()
}

/// 扩容选源：块长/该源估速 + 建连爬坡成本，最小者胜；不可用的源不参选。
pub struct SourceView {
    /// 该源估速（活通道 ewma 均速，无则全局均速，再无则 1）。
    pub speed: f64,
    pub dial_ms: u64,
    pub ramp_ms: u64,
    /// fail_count 未超限。
    pub usable: bool,
}

pub fn pick_source(sources: &[SourceView], piece: u64) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (i, s) in sources.iter().enumerate() {
        if !s.usable {
            continue;
        }
        let ect = piece as f64 / s.speed.max(1.0) + (s.dial_ms + s.ramp_ms) as f64 / 1000.0;
        if best.map(|(_, b)| ect < b).unwrap_or(true) {
            best = Some((i, ect));
        }
    }
    best.map(|(i, _)| i)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_span.rs"]
mod span_tests;
