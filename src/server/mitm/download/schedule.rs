//! 段账本 + 调度公式（纯逻辑，不碰网不碰盘，可单测）。
//! h2 深层适配：三件事共用一条 ect——派发（排队/开新流）、修正切尾、扩容切半。
//! ect = (在途字节 + 待派字节) ÷ 速度 + 爬坡；拨号项已删（连接归池子，开流零拨号）。
//!
//! 单写者原则：一段任一时刻只有一个流在写。切尾 = 主循环把该流的 end
//! 原子量下调，流每帧自查、流到新 end 自停（多写的帧尾截掉），尾巴
//! `[新end, 旧end)` 入队归别的流——从构造上不存在并发写。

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

/// 统一 ect（秒）：(在途字节 + 待派字节) ÷ 速度 + 爬坡。
/// 在途=0 就是开新流；在途>0 就是排在该流后面等它跑完。
/// 速度无样本（<=0）不参与——不用假速度，由调用方过滤。
pub fn ect(in_flight: u64, piece: u64, speed: f64, ramp_ms: u64) -> f64 {
    (in_flight as f64 + piece as f64) / speed + ramp_ms as f64 / 1000.0
}

/// 修正候选：一条流的调度快照。
pub struct ChanView {
    pub id: u32,
    /// 窗口实际产出速率（字节/秒）。
    pub speed: f64,
    /// 持有段剩余。
    pub remain: u64,
    /// 游标（切点基准）。
    pub pos: u64,
    /// 该流爬坡毫秒（ect 的爬坡项）。
    pub ramp_ms: u64,
}

/// 修正切尾：全场最小 ect（在途÷速度+爬坡）+ 0.8s 为豁免线，超线的流切到
/// `pos + (豁免线−自身爬坡)×速度`——只留自己 0.8 秒 + 最快流完工时间的那份，
/// 尾巴交出去。锚定实测 ect 最小值，不碰总剩余 R（无主尾巴/未起步流把 R 撑大
/// 时旧水位模型就空转）；豁免线天然缓震。单流自身 ect 即最小 → 恒豁免不切。
/// 返回 (流 id, 新 end)。
pub fn plan_cuts(cands: &[ChanView]) -> Vec<(u32, u64)> {
    /// 豁免线富余：各流允许的完工错峰（秒）。
    const CUT_SLACK_SECS: f64 = 0.8;
    let min_ect = cands
        .iter()
        .filter(|c| c.speed > 0.0)
        .map(|c| ect(c.remain, 0, c.speed, c.ramp_ms))
        .fold(f64::INFINITY, f64::min);
    if !min_ect.is_finite() {
        return Vec::new();
    }
    let target = min_ect + CUT_SLACK_SECS;
    cands
        .iter()
        .filter(|c| c.speed > 0.0)
        .filter_map(|c| {
            let e = ect(c.remain, 0, c.speed, c.ramp_ms);
            if e <= target {
                return None;
            }
            // 切点是产出时间×速度，爬坡不是产出，先从豁免线里扣掉。
            let produce_secs = (target - c.ramp_ms as f64 / 1000.0).max(0.0);
            Some((c.id, c.pos + (produce_secs * c.speed) as u64))
        })
        .collect()
}

/// 派发裁决：一块活给谁。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assignee {
    /// 在这个源上开一条新流来接。
    Build(usize),
    /// 没有值得动手的候选：留给在跑的流跑完自然接（隐式排队，不产生动作）。
    Queue,
}

/// 派发：两条路比 ect，最小者胜。
/// - 开新流：ect = 待派÷该源每流平均速度 + 爬坡（h2 开流零拨号）。
/// - 排队：ect = (待派+在途)÷该流实测速度 + 爬坡；赢了不动作，尾巴留账本，
///   等那条流跑完的同一唤醒里自然接走（隐式排队），期间有更优候选可改派。
/// 无速度样本的候选不参与；全无样本返回 None。
///
/// `queue`: (流 id, 该流 ewma 速度, 其在途剩余, 其源 ramp_ms)
/// `build`: (源下标, 该源估速, 其源 ramp_ms)
pub fn plan_dispatch(
    piece: u64,
    queue: &[(u32, f64, u64, u64)],
    build: &[(usize, f64, u64)],
) -> Option<Assignee> {
    let mut best: Option<(Assignee, f64)> = None;
    for &(_id, v, in_flight, ramp) in queue {
        if v <= 0.0 {
            continue;
        }
        let e = ect(in_flight, piece, v, ramp);
        if best.as_ref().is_none_or(|(_, b)| e < *b) {
            best = Some((Assignee::Queue, e));
        }
    }
    for &(si, v, ramp) in build {
        if v <= 0.0 {
            continue;
        }
        let e = ect(0, piece, v, ramp);
        if best.as_ref().is_none_or(|(_, b)| e < *b) {
            best = Some((Assignee::Build(si), e));
        }
    }
    best.map(|(a, _)| a)
}

/// 扩容地板：尾巴至少要值一条新流的爬坡成本——爬坡×速度。
/// 爬坡是毫秒，先折成秒再乘速度。低于这个数的活，新流还没产出就吃完了。
pub fn expand_min_remain(ramp_ms: u64, speed: f64) -> u64 {
    (ramp_ms as f64 / 1000.0 * speed) as u64
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_span.rs"]
mod span_tests;
