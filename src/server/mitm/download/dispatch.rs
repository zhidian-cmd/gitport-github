//! 调度台：无状态 ECT 公式台——候选进来、胜者出去，自己不记任何账。
//! 三公式（定稿口径，自动按候选类别分派）：
//!   空闲 = 片字节 ÷ 速度 + 爬坡；
//!   新建 = 片字节 ÷ 速度 + 爬坡 + 建连；
//!   忙碌 = (在途 + 排队 + 本片) ÷ 速度 + 爬坡。
//! 速度由智能助手测得（通道架拼候选时已填好）；这里只做算术与裁决。
use super::legs::BUILD_WINDOW;
use super::rack::Candidate;
use std::time::Duration;

/// 新建候选建连记忆缺失时的保守估计：不摸底就不轻举妄动（按收割窗顶格算）。
fn birth_or_fallback(c: &Candidate) -> f64 {
    c.birth.map(|d| d.as_secs_f64()).unwrap_or(BUILD_WINDOW.as_secs_f64())
}

/// 单候选 ECT：这片字节预计多久交到客户端手里。速度未知 → None（降级裁决兜底）。
pub(crate) fn ect(c: &Candidate, slice_bytes: u64) -> Option<Duration> {
    let speed = c.speed_bps? as f64;
    if speed <= 0.0 {
        // 0 速度（卡住没出字节）＝ ECT 不可知，交降级裁决，防除零无穷大。
        return None;
    }
    let ramp = c.ramp.unwrap_or_default().as_secs_f64();
    let total = if c.chan_id.is_none() {
        // 新建：传片 + 爬坡 + 建连。
        slice_bytes as f64 / speed + ramp + birth_or_fallback(c)
    } else if c.busy {
        // 忙碌：前面压着的字节（在途 + 排队）连同本片一起除以速度，再排爬坡。
        (c.inflight + c.queued + slice_bytes) as f64 / speed + ramp
    } else {
        // 空闲：本片 ÷ 速度 + 爬坡。
        slice_bytes as f64 / speed + ramp
    };
    Some(Duration::from_secs_f64(total))
}

/// 胜者裁决：已知 ECT 最小者胜（平手取先）；全员速度未知时降级——
/// 空闲在架 > 忙碌在架 > 新建（不摸底的建连最贵），同类取先。
pub(crate) fn pick(cands: &[Candidate], slice_bytes: u64) -> Option<Candidate> {
    let mut best: Option<(Duration, usize)> = None;
    for (i, c) in cands.iter().enumerate() {
        if let Some(t) = ect(c, slice_bytes) {
            if best.map(|(b, _)| t < b).unwrap_or(true) {
                best = Some((t, i));
            }
        }
    }
    let idx = best.map(|(_, i)| i).or_else(|| {
        cands.iter().position(|c| !c.busy && c.chan_id.is_some())
            .or_else(|| cands.iter().position(|c| c.busy))
            .or_else(|| cands.iter().position(|c| c.chan_id.is_none()))
    })?;
    Some(Candidate {
        chan_id: cands[idx].chan_id,
        source: cands[idx].source.clone(),
        busy: cands[idx].busy,
        speed_bps: cands[idx].speed_bps,
        ramp: cands[idx].ramp,
        birth: cands[idx].birth,
        inflight: cands[idx].inflight,
        queued: cands[idx].queued,
    })
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/dispatch.rs"]
mod tests;
