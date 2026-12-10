//! 调度公式（纯逻辑，不碰网不碰盘）：派发、修正、扩容共用 ect=(在途+待派)÷速度+爬坡。
//! 单写者：一段同时只有一个流写；切尾只下调 end，流到新 end 自停，尾巴入队——构造上无并发写。

/// 剩余 [head,total) 切成 n 段等长，末段吃零头；不足 n 段则为一段。返回 (start,end) 对。
pub fn deal_spans(head: u64, total: u64, n: u32) -> Vec<(u64, u64)> {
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
            out.push((start, end));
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
    /// 产出速率（字节/秒）。
    pub speed: f64,
    /// 持有段剩余字节。
    pub remain: u64,
    /// 切点基准游标。
    pub pos: u64,
    /// 该流爬坡毫秒（ect 的爬坡项）。
    pub ramp_ms: u64,
}

/// 修正切尾：全场最小 ect+0.8s 为豁免线，超线者切到 pos+(豁免线−爬坡)×速度，尾巴交出。
/// 锚定实测最小值、不碰总剩余（它会被无主尾巴撑大）；单流自身最小即恒豁免。返回 (流 id, 新 end)。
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

/// 派发比两条 ect，最小者胜：Some(源下标)=在该源开新流，None=排队赢（不动，尾巴留账本隐式排队）。
/// 开新流=待派÷该源人均速度+爬坡；排队=(待派+在途)÷实测速度+爬坡。无速度样本不参选。
/// queue=(速度,在途剩余,爬坡ms)；build=(源下标,源估速,爬坡ms)。
pub fn plan_dispatch(
    piece: u64,
    queue: &[(f64, u64, u64)],
    build: &[(usize, f64, u64)],
) -> Option<usize> {
    // 排队一路取最小 ect（尾巴留账本 = 不动作）；开新流一路依次挑战，更小者胜（同 ect 先到优先）。
    let mut best = queue
        .iter()
        .filter(|&&(v, ..)| v > 0.0)
        .map(|&(v, in_flight, ramp)| ect(in_flight, piece, v, ramp))
        .fold(f64::INFINITY, f64::min);
    let mut winner = None;
    for &(si, v, ramp) in build {
        if v <= 0.0 {
            continue;
        }
        let e = ect(0, piece, v, ramp);
        if e < best {
            best = e;
            winner = Some(si);
        }
    }
    winner
}

/// 扩容地板：尾巴须够付新流爬坡成本=爬坡(折秒)×速度，低于此数新流还没产出就吃完。
pub fn expand_min_remain(ramp_ms: u64, speed: f64) -> u64 {
    (ramp_ms as f64 / 1000.0 * speed) as u64
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_span.rs"]
mod span_tests;
