//! 段账本：唯一的调度真值（主循环独占，worker 只报事件）。不变量（测试钉死）：
//! 段表按起点首尾相接覆盖 [head,total)；每个未下字节只在无主段或某持有者的 [cursor,end) 里；
//! 每字节至多写一次（游标只进不退）。进度/剩余/完成全从账本推导，无影子状态。

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_ledger.rs"]
mod ledger_tests;

/// 段账本里的一条：区间 + 游标 + 持有者。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LSpan {
    pub start: u64,
    /// 排他终点；切尾时下缩。
    pub end: u64,
    /// 已交字节游标（绝对偏移），事件推进，恒在 [start, end]。
    pub cursor: u64,
    /// 持有通道；None = 无主（待派）。
    pub holder: Option<u32>,
}

impl LSpan {
    pub fn remain(&self) -> u64 {
        self.end - self.cursor
    }
    /// 是否无主且还有活。
    pub fn unowned(&self) -> bool {
        self.holder.is_none() && self.cursor < self.end
    }
}

/// 切尾产物（纯数据，派发单位）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tail {
    pub start: u64,
    pub end: u64,
}

impl Tail {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }
}

pub struct Ledger {
    head: u64,
    total: u64,
    spans: Vec<LSpan>,
}

impl Ledger {
    /// 空账本：首片 [0, head) 视为已交，剩余 [head, total) 为一段无主。
    pub fn new(head: u64, total: u64) -> Self {
        Ledger {
            head,
            total,
            spans: if total > head {
                vec![LSpan { start: head, end: total, cursor: head, holder: None }]
            } else {
                Vec::new()
            },
        }
    }

    /// 段表只读视图。
    pub fn spans(&self) -> &[LSpan] {
        &self.spans
    }

    /// 已交字节（含首片）。
    pub fn done(&self) -> u64 {
        self.spans.iter().map(|s| s.cursor - s.start).sum::<u64>() + self.head
    }

    pub fn is_complete(&self) -> bool {
        self.done() == self.total
    }

    /// 起步均分注入：把无主段整体替换为给定分段（首尾相接覆盖同区间）。
    /// 只允许在无人持有时调用（起步态）。
    pub fn seed(&mut self, spans: Vec<(u64, u64)>) {
        debug_assert!(self.spans.iter().all(|s| s.holder.is_none()));
        self.spans = spans
            .into_iter()
            .filter(|(s, e)| e > s)
            .map(|(start, end)| LSpan { start, end, cursor: start, holder: None })
            .collect();
    }

    /// 最大的无主块。派发按块大小走 ect。
    pub fn largest_unowned(&self) -> Option<(u64, u64, u64)> {
        self.spans
            .iter()
            .filter(|s| s.unowned())
            .max_by_key(|s| s.remain())
            .map(|s| (s.start, s.end, s.cursor))
    }

    /// 派发登记：无主段 [start, …) 交给 holder。不存在/已有主/已完 → false。
    /// 这是不变量②的落点：assign 即入账，不存在账本外状态。
    pub fn assign(&mut self, start: u64, holder: u32) -> bool {
        let Some(s) = self.spans.iter_mut().find(|s| s.start == start) else {
            return false;
        };
        if s.holder.is_some() || s.cursor >= s.end {
            return false;
        }
        s.holder = Some(holder);
        true
    }

    /// 切尾产物插回账本为无主段。段须首尾相接不重叠，起点相同或区间相交即拒绝返 false；
    /// 重叠会让两条流写同一字节区间，调用方须据此停派发。
    pub fn insert_unowned(&mut self, start: u64, end: u64) -> bool {
        if end <= start {
            return false;
        }
        if self.spans.iter().any(|s| {
            // 起点重复，或区间 [start,end) 与 [s.start,s.end) 相交（半开区间）。
            s.start == start || (start < s.end && s.start < end)
        }) {
            return false;
        }
        let pos = self.spans.partition_point(|s| s.start < start);
        self.spans
            .insert(pos, LSpan { start, end, cursor: start, holder: None });
        true
    }

    /// 续传时把游标对齐到文件已有长度。Written 事件可能滞后/丢失，以磁盘为准，
    /// 保证账本游标 == 文件已覆盖字节，杜绝账本说完成而文件有洞。
    pub fn resume(&mut self, holder: u32, start: u64, have: u64) -> bool {
        if let Some(s) = self.spans.iter_mut().find(|s| s.holder == Some(holder) && s.start == start) {
            // 游标只进不退：文件长度比账本多就追上（纠正 Written 丢失），
            // 比账本少就保留（切尾已钳过的游标不许回退）。
            let disk = (start + have).clamp(s.start, s.end);
            s.cursor = s.cursor.max(disk);
            true
        } else {
            false
        }
    }

    /// 上报写入 n 字节：按 (holder,段起点) 精确匹配推进游标。带段起点防错投——
    /// 迟到的旧段事件不能推新段游标；匹配不到（已切走/重派）即作废。
    pub fn written(&mut self, holder: u32, start: u64, n: u64) {
        if let Some(s) = self.spans.iter_mut()
            .find(|s| s.holder == Some(holder) && s.start == start)
        {
            s.cursor = (s.cursor + n).min(s.end);
        }
    }

    /// 持有者段完成：游标到终点，释放持有。
    pub fn complete_span(&mut self, holder: u32) {
        if let Some(s) = self.spans.iter_mut().find(|s| s.holder == Some(holder)) {
            s.cursor = s.end;
            s.holder = None;
        }
    }

    /// 持有者失败/被割：段变回无主（游标保留，下一个持有者从游标续传）。
    pub fn release(&mut self, holder: u32) {
        if let Some(s) = self.spans.iter_mut().find(|s| s.holder == Some(holder)) {
            s.holder = None;
        }
    }

    /// 切尾：持有者段终点缩到 new_end（不小于游标——已写的字节不回吐），
    /// 余量 [new_end, 旧end) 作为 Tail 返回（可能长度 0 = 没得切）。
    pub fn shrink(&mut self, holder: u32, new_end: u64) -> Tail {
        let Some(s) = self.spans.iter_mut().find(|s| s.holder == Some(holder)) else {
            return Tail { start: 0, end: 0 };
        };
        let new_end = new_end.clamp(s.cursor, s.end);
        let tail = Tail { start: new_end, end: s.end };
        s.end = new_end;
        tail
    }

    /// 持有者的段 (start, end, cursor)。
    pub fn holder_span(&self, holder: u32) -> Option<(u64, u64, u64)> {
        self.spans
            .iter()
            .find(|s| s.holder == Some(holder))
            .map(|s| (s.start, s.end, s.cursor))
    }
}
