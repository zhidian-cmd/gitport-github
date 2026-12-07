//! 调度纯逻辑：段模型（动态切片）+ ect 计算。不碰网络、不碰盘，便于单测。
//!
//! 段模型按 IDM 的规则（移植自 misterdownloadmanager 的 planner）：开局一整段；
//! 空闲连接领活时 ① 有无主未完段先领 → ② 接管「还没收到首字节且已等够爬坡时间」
//! 的下一段（IDM 抢占规则）→ ③ 把最大段对半分（切点对齐 4KB，剩不小于 min_split，
//! 且按现速度算「快跑完的段不切」）。worker 写盘前必须先认领（claim），分割点永远
//! 落在已认领边界上，绝不切进正在写的字节；写完提交（commit）推进游标，游标之前
//! 的字节视为已在盘上。
//!
//! ect 判据保留：全局 ect = 剩余字节 ÷ 各通道速度之和。

/// 切点尽量对齐到这个边界。
const ALIGN: u64 = 4096;
/// 一个段的连接速度「算数」的下限：收到这么多字节且跑了这么久才报速。
pub const SHOWN_BYTES: u64 = 64 * 1024;
pub const SHOWN_TIME: std::time::Duration = std::time::Duration::from_millis(250);
/// 判卡死：静默要超过这个次数的「平时最长间隙」才算异常（慢慢吞吞但稳定的连接不算卡）。
const STALL_GAPS: u32 = 4;

pub type WorkerId = u32;

/// 一段连续区间。位置都是字节偏移；区间半开 [start, end)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub start: u64,
    /// [start, cursor) 已写盘。
    pub cursor: u64,
    /// [cursor, reserved) 已被 worker 认领、正在写。
    pub reserved: u64,
    /// 排他终点；段被切分时往下缩。
    pub end: u64,
    pub worker: Option<WorkerId>,
    /// 当前 worker 已为这段收到数据（不能再被抢占）。
    pub receiving: bool,
    /// 当前 worker 什么时候拿到这段。
    pub given_at: Option<std::time::Instant>,
    /// 当前 worker 上次认领（收到字节）的时刻：连接的最后一个字节。
    pub heard_at: Option<std::time::Instant>,
    /// 从什么时候起在等字节：上次认领时刻。用于量「平时一次静默多久」。
    pub listening_since: Option<std::time::Instant>,
    /// 两次认领之间最长的静默：这条连接的正常节奏。
    pub longest_gap: std::time::Duration,
    /// 当前 worker 首次认领的时刻 + 之后共认领多少字节：这条连接的速度。
    pub since: Option<std::time::Instant>,
    pub got: u64,
}

impl Segment {
    fn unclaimed(&self) -> u64 {
        self.end - self.reserved
    }
}

/// 发给 worker 的活：取 [from, to)；`to` 之后可能被切小（见 [`Planner::claim`]）。
/// `written` 是 [from - written, from) 已在盘上（续传/接管的段；新切分为 0）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub from: u64,
    pub to: u64,
    pub written: u64,
    /// 这段原主还没收到数据就被接管了：它下次认领会拿到 Lost。
    pub preempted: Option<WorkerId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// 允许写这么多字节（可能比要的少：这段刚被切走了一部分）。
    Granted(u64),
    /// 这个位置已经不归这个 worker 了：重新领活。
    Lost,
}

#[derive(Clone, Debug)]
pub struct Planner {
    /// 总大小（水位再平衡算总剩余用）。
    size: u64,
    min_split: u64,
    /// 没收到首字节的段等这么久才允许被接管（约两次首字节时间）。
    preempt_after: std::time::Duration,
    /// 静默超过这么久算卡死（还要远超它平时的间隙）。
    stall_after: std::time::Duration,
    /// 任意连接上次认领字节的时刻：别人还活着在收数据。
    last_claim: Option<std::time::Instant>,
    /// 本下载「一条连接的正常速度」字节/秒：已完成段的均速指数滑动平均（0.7 旧 + 0.3 新）。
    /// 还没报出自己速度的段用它来判。
    pace: Option<f64>,
    /// 按 start 排序、首尾相接、盖满 [0, size)。
    segs: Vec<Segment>,
}

fn fresh(start: u64, end: u64, worker: Option<WorkerId>) -> Segment {
    let now = worker.map(|_| std::time::Instant::now());
    Segment {
        start,
        cursor: start,
        reserved: start,
        end,
        worker,
        receiving: false,
        given_at: now,
        heard_at: now,
        listening_since: now,
        longest_gap: std::time::Duration::ZERO,
        since: None,
        got: 0,
    }
}

impl Planner {
    /// 一个 `size` 字节的新下载，前 `head_done` 字节已在盘上（探测首片）。
    /// `min_split`（≥1）是切分后每半的最小长度。
    pub fn new(size: u64, min_split: u64, head_done: u64) -> Self {
        let head_done = head_done.min(size);
        let mut first = fresh(0, size, None);
        first.cursor = head_done;
        first.reserved = head_done;
        Planner {
            size,
            min_split: min_split.max(1),
            preempt_after: std::time::Duration::ZERO,
            stall_after: std::time::Duration::MAX,
            last_claim: None,
            pace: None,
            segs: if size == 0 { Vec::new() } else { vec![first] },
        }
    }

    pub fn set_preempt_after(&mut self, d: std::time::Duration) {
        self.preempt_after = d;
    }

    pub fn set_stall_after(&mut self, d: std::time::Duration) {
        self.stall_after = d;
    }

    /// 总大小（水位再平衡算总剩余用）。
    pub fn size(&self) -> u64 {
        self.size
    }

    /// 段清单（单测验收 + 主循环日志用）。
    pub fn segments(&self) -> &[Segment] {
        &self.segs
    }

    /// 已写盘字节。
    pub fn downloaded(&self) -> u64 {
        self.segs.iter().map(|s| s.cursor - s.start).sum()
    }

    pub fn is_complete(&self) -> bool {
        self.segs.iter().all(|s| s.cursor == s.end)
    }

    /// 空闲 worker `w` 领下一段活。`after` 是它刚完成那段的终点（没有则 None）。
    /// 返回 None 表示没活可干（worker 待命或退出）。
    pub fn assign(&mut self, w: WorkerId, after: Option<u64>) -> Option<Assignment> {
        self.release(w);

        // 1. 无主未完段——优先接在它刚停下的位置后面。
        let open = |s: &Segment| s.worker.is_none() && s.unclaimed() > 0;
        let pick = self
            .segs
            .iter()
            .position(|s| open(s) && Some(s.start) == after)
            .or_else(|| self.segs.iter().position(open));
        if let Some(i) = pick {
            return Some(self.give(i, w, None));
        }

        // 2. IDM 抢占规则：刚完成位置的下一分段，其连接还没收到数据且已等够爬坡时间。
        if let Some(a) = after {
            let hit = self.segs.iter().position(|s| {
                s.start == a
                    && s.worker.is_some()
                    && !s.receiving
                    && s.unclaimed() > 0
                    && s.given_at.is_none_or(|t| t.elapsed() >= self.preempt_after)
            });
            if let Some(i) = hit {
                let pre = self.segs[i].worker;
                return Some(self.give(i, w, pre));
            }
        }

        // 3. 把最大段对半分——但它的连接按现速度快跑完了就不切（省一次白跑的请求）。
        let now = std::time::Instant::now();
        let (i, seg) = self
            .segs
            .iter()
            .enumerate()
            .filter(|(_, s)| self.worth_splitting(s, now))
            .max_by_key(|(i, s)| (s.unclaimed(), std::cmp::Reverse(*i)))?;
        let half = seg.unclaimed() / 2;
        if half < self.min_split {
            return None;
        }
        let mut mid = seg.reserved + half;
        let aligned = mid - mid % ALIGN;
        if aligned >= seg.reserved + self.min_split {
            mid = aligned;
        }
        Some(self.split_at(i, mid, w))
    }

    /// 段 `i` 缩到 `mid` 为止；`w` 接走剩下的。
    fn split_at(&mut self, i: usize, mid: u64, w: WorkerId) -> Assignment {
        let end = self.segs[i].end;
        self.segs[i].end = mid;
        self.segs.insert(i + 1, fresh(mid, end, Some(w)));
        Assignment {
            from: mid,
            to: end,
            written: 0,
            preempted: None,
        }
    }

    /// 切了 `s` 能不能让文件更早下完：它的连接按已亮出的速度，还剩至少两倍爬坡时间
    /// （约四个首字节时间）的活才值得切。还没亮出速度的段按全场节奏估。
    fn worth_splitting(&self, s: &Segment, now: std::time::Instant) -> bool {
        let Some(speed) = shown_speed(s, now).or(self.pace).filter(|v| *v > 0.0) else {
            return true;
        };
        let left = std::time::Duration::from_secs_f64(s.unclaimed() as f64 / speed);
        left >= self.preempt_after * 2
    }

    /// worker `w` 想在 `pos` 写 `len` 字节（它的下一个未写位置）。
    pub fn claim(&mut self, w: WorkerId, pos: u64, len: u64) -> Claim {
        let Some(s) = self.segs.iter_mut().find(|s| s.worker == Some(w)) else {
            return Claim::Lost;
        };
        if pos != s.reserved {
            return Claim::Lost;
        }
        let n = len.min(s.unclaimed());
        s.reserved += n;
        if n > 0 {
            let now = std::time::Instant::now();
            // 只量字节与字节之间的间隙：首字节前的等待不算。
            if s.receiving {
                if let Some(listening) = s.listening_since {
                    s.longest_gap = s.longest_gap.max(now - listening);
                }
            }
            s.since.get_or_insert(now);
            s.got += n;
            s.heard_at = Some(now);
            s.listening_since = Some(now);
            s.receiving = true;
            self.last_claim = Some(now);
        }
        Claim::Granted(n)
    }

    /// worker `w` 已把字节写到 `upto`。段写满时返回 Some(终点)（worker 释放，
    /// 下次 assign 带 after = Some(终点)）。
    pub fn commit(&mut self, w: WorkerId, upto: u64) -> Option<u64> {
        let s = self.segs.iter_mut().find(|s| s.worker == Some(w))?;
        s.cursor = upto.clamp(s.cursor, s.reserved);
        if s.cursor < s.end {
            return None;
        }
        // 这条连接的速度：从它这段的首字节到末字节。半秒内完成的也算
        // （跟 shown_speed 不同，那边要等更稳的数）。
        let speed = s
            .since
            .zip(s.heard_at)
            .map(|(first, last)| last.saturating_duration_since(first))
            .filter(|took| s.got >= SHOWN_BYTES && *took >= std::time::Duration::from_millis(50))
            .map(|took| s.got as f64 / took.as_secs_f64());
        s.worker = None;
        s.receiving = false;
        let end = s.end;
        if let Some(v) = speed {
            self.pace = Some(self.pace.map_or(v, |p| p * 0.7 + v * 0.3));
        }
        Some(end)
    }

    /// 把段 `i` 交给 worker `w`。`preempted` 是被挤掉的原主（它下次认领拿 Lost）。
    fn give(&mut self, i: usize, w: WorkerId, preempted: Option<WorkerId>) -> Assignment {
        let s = &mut self.segs[i];
        let now = std::time::Instant::now();
        s.worker = Some(w);
        s.receiving = false;
        s.given_at = Some(now);
        s.heard_at = Some(now);
        s.listening_since = Some(now);
        s.longest_gap = std::time::Duration::ZERO;
        s.since = None;
        s.got = 0;
        s.reserved = s.cursor;
        Assignment {
            from: s.cursor,
            to: s.end,
            written: s.cursor - s.start,
            preempted,
        }
    }
    /// worker `w` 失败/退出：段变回无主，没写盘的认领作废（那些字节会重新取）。
    pub fn release(&mut self, w: WorkerId) {
        if let Some(s) = self.segs.iter_mut().find(|s| s.worker == Some(w)) {
            s.worker = None;
            s.reserved = s.cursor;
            s.receiving = false;
        }
    }

    /// worker `w` 是否握着一段。
    pub fn holds(&self, w: WorkerId) -> bool {
        self.segs.iter().any(|s| s.worker == Some(w))
    }

    /// worker `w` 握住当前段多久了（僵尸通道清除用）。没握段为 None。
    pub fn held_since(&self, w: WorkerId) -> Option<std::time::Instant> {
        self.segs
            .iter()
            .find(|s| s.worker == Some(w))
            .and_then(|s| s.given_at)
    }

    /// worker `w` 从 `at` 起还能取多少字节（段被切后终点下缩）。
    /// None：它已不握任何段。
    pub fn room(&self, w: WorkerId, at: u64) -> Option<u64> {
        let s = self.segs.iter().find(|s| s.worker == Some(w))?;
        Some(s.end.saturating_sub(at))
    }

    /// worker `w` 这条连接已亮出的速度（字节/秒）：这段收到 ≥SHOWN 字节且跑了
    /// ≥SHOWN_IN 才算数，不然 None（还没到能下结论的时候）。
    pub fn shown_speed_of(&self, w: WorkerId) -> Option<f64> {
        let s = self.segs.iter().find(|s| s.worker == Some(w))?;
        shown_speed(s, std::time::Instant::now())
    }

    /// 全场节奏（已完成段的滑动均速）。还没完成的下载没有历史时为 None。
    pub fn pace(&self) -> Option<f64> {
        self.pace
    }

    /// worker `w` 是否卡死到值得把尾巴切给别人：静默超过「卡死线」（stall_after 与
    /// 它平时最长间隙的 4 倍取大），且静默开始后别的连接还收到过字节——链路是通的，
    /// 只有它这条路不通。全都静默时（整条线断了）谁也不算卡。
    pub fn stalled_tail(&self, w: WorkerId) -> bool {
        let now = std::time::Instant::now();
        let Some((heard, limit)) = self
            .segs
            .iter()
            .position(|s| s.worker == Some(w))
            .and_then(|i| self.quiet(i, now))
        else {
            return false;
        };
        // 静默开始后一刻钟内别家还在收：链路没问题。
        self.last_claim
            .zip(heard.checked_add(limit / 4))
            .is_some_and(|(t, later)| t >= later)
    }

    /// 段 `i` 的连接已静默多久才判卡：stall_after 与 4 倍常态间隙取大。
    /// 从没等到字节、段也还有活的才参与。
    fn quiet(&self, i: usize, now: std::time::Instant) -> Option<(std::time::Instant, std::time::Duration)> {
        let s = &self.segs[i];
        let heard = s
            .listening_since
            .filter(|_| s.worker.is_some() && s.cursor < s.end)?;
        // 还没收到首字节的：请求可能在路上，给足抢占宽限的两倍，免得慢首包的
        // 镜像被反复掐了重连（周期性跳水）。收到数据后回到正常卡死线。
        let base = if s.receiving {
            self.stall_after
        } else {
            self.stall_after.max(self.preempt_after * 2)
        };
        let limit = base.max(s.longest_gap * STALL_GAPS);
        (now.saturating_duration_since(heard) >= limit).then_some((heard, limit))
    }

    /// 把 worker `w` 手段的尾巴切下来挂回无主（主循环 ect 体检/卡死检测用）。
    /// 它一个字节都没收到过就整段退回。返回是否切了。
    pub fn shed_tail(&mut self, w: WorkerId) -> bool {
        let Some(i) = self.segs.iter().position(|s| s.worker == Some(w)) else {
            return false;
        };
        if !self.segs[i].receiving {
            // 没收到过数据：整段退回，原主下次认领拿 Lost。
            let s = &mut self.segs[i];
            s.worker = None;
            s.reserved = s.cursor;
            s.receiving = false;
            return true;
        }
        let reserved = self.segs[i].reserved;
        let end = self.segs[i].end;
        if reserved >= end {
            return false;
        }
        self.segs[i].end = reserved;
        self.segs.insert(i + 1, fresh(reserved, end, None));
        true
    }

    /// 起步均分：把还没人认领的剩余预切成约 n 等份，每条新通道一出生就领到
    /// 自己那份——首请求不再超量问整段、不再串行等前一条切出来。已有超过一条
    /// 通道在干活时不重复切；每份不足 min_split 就少切几份。
    pub fn spread(&mut self, n: u32) {
        if self.segs.iter().filter(|s| s.worker.is_some()).count() > 1 {
            return;
        }
        let mut pieces: Vec<u64> = self
            .segs
            .iter()
            .map(|s| u64::from(s.unclaimed() > 0))
            .collect();
        let mut given: u64 = pieces.iter().sum();
        if given >= u64::from(n) {
            return;
        }
        while given < u64::from(n) {
            // 下一份给「再多一份后每份仍最大」的段：切出来大体均匀。
            let next = self
                .segs
                .iter()
                .zip(&pieces)
                .enumerate()
                .filter(|(_, (_, k))| **k > 0)
                .map(|(i, (s, k))| (i, s.unclaimed() / (k + 1)))
                .max_by_key(|&(i, piece)| (piece, std::cmp::Reverse(i)));
            match next {
                Some((i, piece)) if piece >= self.min_split => pieces[i] += 1,
                _ => break,
            }
            given += 1;
        }
        let mut segs = Vec::with_capacity(given as usize);
        for (s, &k) in self.segs.iter().zip(&pieces) {
            let cuts = cuts(s.reserved, s.end, k);
            let Some(&first_end) = cuts.first() else {
                segs.push(*s);
                continue;
            };
            // 首份留给原段（保留游标与已认领字节），其余全部新开。
            segs.push(Segment {
                end: first_end,
                ..*s
            });
            for (j, &start) in cuts.iter().enumerate() {
                let end = cuts.get(j + 1).copied().unwrap_or(s.end);
                segs.push(fresh(start, end, None));
            }
        }
        self.segs = segs;
    }

    /// 新来一条连接能立刻领到多大一块活：无主未完段的大小，或最大可切段的一半。
    /// None：没活可加人（都分完了或都不值得再切）。
    pub fn work_for_new(&self) -> Option<u64> {
        if let Some(s) = self.segs.iter().find(|s| s.worker.is_none() && s.unclaimed() > 0) {
            return Some(s.unclaimed());
        }
        let now = std::time::Instant::now();
        let (_, seg) = self
            .segs
            .iter()
            .enumerate()
            .filter(|(_, s)| self.worth_splitting(s, now))
            .max_by_key(|(_, s)| s.unclaimed())?;
        let half = seg.unclaimed() / 2;
        (half >= self.min_split).then_some(half)
    }
}

/// 把 `[from, end)` 切成 k 份的分割点（k<2 无点），尽量落在 ALIGN 边界且不产生空份。
fn cuts(from: u64, end: u64, k: u64) -> Vec<u64> {
    if k < 2 {
        return Vec::new();
    }
    let piece = (end - from) / k;
    let mut cuts: Vec<u64> = (1..k)
        .map(|i| {
            let at = from + i * piece;
            let aligned = at - at % ALIGN;
            if aligned > from + (i - 1) * piece {
                aligned
            } else {
                at
            }
        })
        .collect();
    cuts.dedup();
    cuts
}

/// 段 `s` 的连接已亮出的速度（字节/秒）：收到够量、跑了够久才算数。
fn shown_speed(s: &Segment, now: std::time::Instant) -> Option<f64> {
    let since = s
        .since
        .filter(|_| s.worker.is_some() && s.got >= SHOWN_BYTES)?;
    let took = now.saturating_duration_since(since);
    (took >= SHOWN_TIME).then(|| s.got as f64 / took.as_secs_f64())
}

/// 一个通道的调度快照（ect 判据用）。
#[derive(Clone, Debug)]
pub struct Snap {
    /// 区间速度（字节/秒）。
    pub speed: f64,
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

/// 水位填充再平衡：理想的剩余工作量按速度比例分，R_i* = R·v_i/Σv
/// （快通道多拿、慢通道少拿，全场 ect 同时归一）。超 R_i*×hysteresis 的通道
/// 该切尾巴让出去。
///
/// 输入 `cands`：在跑且已亮速的通道 (下标, 字节/秒, 剩余字节)；`total_remaining`
/// 是全下载剩余（含无主段——无主段会被空闲/新建通道领走，摊薄每份理想量，
/// 摊完还不够超载的才真切）。
pub fn plan_rebalance(
    cands: &[(u32, f64, u64)],
    total_remaining: u64,
    hysteresis: f64,
) -> Vec<u32> {
    let sum_v: f64 = cands.iter().map(|(_, v, _)| *v).sum();
    if cands.is_empty() || sum_v <= 0.0 {
        return Vec::new();
    }
    let r = total_remaining as f64;
    cands
        .iter()
        .filter(|(_, v, room)| {
            let ideal = r * v / sum_v;
            (*room as f64) > ideal * hysteresis
        })
        .map(|(id, _, _)| *id)
        .collect()
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_schedule.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_planner.rs"]
mod planner_tests;
