//! 段账本不变量单测：首尾相接、全覆盖、每字节恰好一次、切尾/回收/派发不破账。

use super::*;
use std::collections::HashSet;

const MB: u64 = 1 << 20;

/// 不变量①：段表按起点升序、首尾相接、精确覆盖 [head, total)。
fn check_coverage(l: &Ledger, head: u64, total: u64) {
    let mut expect = head;
    for s in l.spans() {
        assert_eq!(s.start, expect, "段必须首尾相接: {s:?}");
        assert!(
            s.start <= s.cursor && s.cursor <= s.end,
            "游标越界: {s:?}"
        );
        expect = s.end;
    }
    assert_eq!(expect, total, "覆盖到总长");
}

#[test]
fn seed_and_basic_accounting() {
    let head = 8 * 1024u64;
    let total = 10 * MB;
    let mut l = Ledger::new(head, total);
    check_coverage(&l, head, total);
    assert_eq!(l.done(), head);
    assert_eq!(l.remaining(), total - head);

    // 起步均分注入后仍全覆盖。
    l.seed(vec![(head, head + 5 * MB), (head + 5 * MB, total)]);
    check_coverage(&l, head, total);
    assert_eq!(l.done(), head);
    assert_eq!(l.remaining(), total - head);
        assert!(!l.is_complete());
}

#[test]
fn assign_written_complete_cycle() {
    let mut l = Ledger::new(0, 10 * MB);
    assert!(l.assign(0, 7));
    assert!(l.holder_span(7).is_some());

    // 分批写入,游标推进。
    l.written(7, 0, 3 * MB);
    assert_eq!(l.done(), 3 * MB);
    assert_eq!(l.remaining(), 7 * MB);

    // 段完成:游标到终点,释放持有。
    l.written(7, 0, 7 * MB);
    l.complete_span(7);
    assert!(l.is_complete());
    assert_eq!(l.done(), 10 * MB);
    assert!(l.holder_span(7).is_none());
}

#[test]
fn release_keeps_cursor_for_resume() {
    let mut l = Ledger::new(0, 10 * MB);
    l.assign(0, 1);
    l.written(1, 0, 4 * MB);
    // 连接废了,段收回:无主,游标保留。
    l.release(1);
    assert!(l.holder_span(1).is_none());
    assert_eq!(l.done(), 4 * MB, "已交字节仍在账");

    // 下一个持有者从游标续传,不重下。
    let (start, _end, cursor) = l.largest_unowned().unwrap();
    assert_eq!((start, cursor), (0, 4 * MB));
    assert!(l.assign(start, 2));
    l.written(2, 0, 6 * MB);
    l.complete_span(2);
    assert!(l.is_complete());
    assert_eq!(l.done(), 10 * MB, "每字节恰好一次");
}

#[test]
fn shrink_cuts_tail_back_to_unowned() {
    let mut l = Ledger::new(0, 10 * MB);
    l.assign(0, 1);
    l.written(1, 0, 2 * MB); // 游标 2MB

    // 切尾:终点缩到 6MB,尾巴 [6,10) 变无主(账本暂只覆盖 [0,6))。
    let tail = l.shrink(1, 6 * MB);
    assert_eq!((tail.start, tail.end), (6 * MB, 10 * MB));
    assert_eq!(l.remaining(), 8 * MB, "尾巴没丢,只是换了主人候选");

    // 尾巴插回账本后恢复全覆盖,可派发。
    l.insert_unowned(tail.start, tail.end);
    check_coverage(&l, 0, 10 * MB);
    let (s, e, c) = l.largest_unowned().unwrap();
    assert_eq!((s, e, c), (6 * MB, 10 * MB, 6 * MB));
    assert!(l.assign(s, 2));
    l.written(2, 0, 4 * MB);
    l.complete_span(2);

    // 原持有者写到切点收尾。
    l.written(1, 0, 4 * MB);
    l.complete_span(1);
    assert!(l.is_complete());
}

#[test]
fn shrink_clamps_cursor_and_skips_empty() {
    let mut l = Ledger::new(0, MB);
    l.assign(0, 1);
    l.written(1, 0, MB); // 已写到终点
    // 切到游标之前:钳回游标,尾巴为空(已写的字节不回吐)。
    let tail = l.shrink(1, 0);
    assert_eq!(tail.len(), 0);
    assert!(l.is_complete());
    // 没持有者:无操作。
    assert_eq!(l.shrink(9, 0).len(), 0);
}

#[test]
fn written_clamps_at_end() {
    let mut l = Ledger::new(0, MB);
    l.assign(0, 1);
    // 多报的字节(切尾竞态)被钳住,不越过终点。
    l.written(1, 0, 2 * MB);
    assert_eq!(l.done(), MB);
    assert!(l.is_complete());
}

#[test]
fn insert_unowned_rejects_duplicates_and_empty() {
    let mut l = Ledger::new(0, MB);
    l.insert_unowned(MB, MB + 1);
    assert!(l.spans().iter().any(|s| s.start == MB));
    // 重复起点忽略。
    l.insert_unowned(MB, MB + 2);
    assert_eq!(l.spans().iter().filter(|s| s.start == MB).count(), 1);
    // 空段忽略。
    l.insert_unowned(MB + 5, MB + 5);
    assert!(!l.spans().iter().any(|s| s.start == MB + 5));
}

// ---- 固定种子随机模拟:任意事件序列下,每字节恰好写一次、总能下完 --------------

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

#[test]
fn random_events_write_every_byte_exactly_once() {
    for seed in 1..=8u64 {
        let mut rng = Lcg(seed * 7919);
        let total = 1 + rng.next() % 50_000;
        let mut l = Ledger::new(0, total);
        // 起步均分 3 段。
        let n = 3;
        let s = total / n as u64;
        let mut spans = Vec::new();
        let mut at = 0u64;
        for i in 0..n {
            let end = if i + 1 == n { total } else { at + s };
            spans.push((at, end));
            at = end;
        }
        l.seed(spans);

        // 8 个"通道"随机领段/写/失败,模拟真实事件序列。
        let mut holding: Vec<Option<u64>> = vec![None; 8]; // 每通道持有段起点
        let mut steps = 0;
        while !l.is_complete() && steps < 100_000 {
            steps += 1;
            let w = (rng.next() % 8) as u32;
            let pick = rng.next() % 100;
            if pick < 30 {
                // 领段(空闲通道从最大无主块领)。
                if holding[w as usize].is_none() {
                    if let Some((start, _e, _c)) = l.largest_unowned() {
                        if l.assign(start, w) {
                            holding[w as usize] = Some(start);
                        }
                    }
                }
            } else if pick < 85 {
                // 写一批。
                if holding[w as usize].is_some() {
                    let Some((s, e, c)) = l.holder_span(w) else { continue };
                    let remain = e - c;
                    if remain == 0 {
                        l.complete_span(w);
                        holding[w as usize] = None;
                        continue;
                    }
                    let n = 1 + rng.next() % remain.max(1);
                    l.written(w, s, n);
                    if c + n >= e {
                        l.complete_span(w);
                        holding[w as usize] = None;
                    }
                }
            } else if pick < 92 {
                // 失败:段收回。
                if holding[w as usize].is_some() {
                    l.release(w);
                    holding[w as usize] = None;
                }
            } else {
                // 切尾:持有者剩余减半,尾巴换主人候选。
                if let Some(_start) = holding[w as usize] {
                    if let Some((_s, e, c)) = l.holder_span(w) {
                        let remain = e - c;
                        if remain >= 2 {
                            let tail = l.shrink(w, c + remain / 2);
                            l.insert_unowned(tail.start, tail.end);
                        }
                    }
                }
            }
            // 不变量:覆盖 + 无重叠。
            let mut expect = 0u64;
            let mut seen: HashSet<u64> = HashSet::new();
            for s in l.spans() {
                assert_eq!(s.start, expect, "seed {seed}: 首尾相接被破坏");
                assert!(seen.insert(s.start), "起点重复");
                expect = s.end;
            }
            assert_eq!(expect, total, "seed {seed}: 覆盖断裂");
        }
        // 收尾:必须能下完。
        let mut guard = 0;
        while !l.is_complete() && guard < 10_000 {
            guard += 1;
            let Some((start, e, c)) = l.largest_unowned() else { break };
            assert!(l.assign(start, 0));
            l.written(0, 0, e - c);
            l.complete_span(0);
        }
        assert!(l.is_complete(), "seed {seed}: 卡住没下完");
        assert_eq!(l.done(), total, "seed {seed}: 总量对不上");
    }
}

// ---- 磁盘真相对齐（release 重派场景）--------------------------------------------------------

#[test]
fn resume_aligns_cursor_to_file_length_after_release() {
    // 段 [0, 10MB) 派给 holder 7，写了 3MB 后崩溃 release（起点不变，游标保留）。
    let mut l = Ledger::new(0, 10 * MB);
    assert!(l.assign(0, 7));
    l.written(7, 0, 3 * MB);
    assert_eq!(l.holder_span(7).unwrap().2, 3 * MB);
    l.release(7);
    let (_s, e, c) = l.spans().iter().find(|s| s.start == 0).map(|s| (s.start, s.end, s.cursor)).unwrap();
    assert_eq!((_s, e, c), (0, 10 * MB, 3 * MB));

    // 重派同一个起点 0：磁盘文件 {0}.part 长度就是 3MB（Written 曾丢失也没关系）。
    assert!(l.assign(0, 9));
    assert!(l.resume(9, 0, 3 * MB));
    assert_eq!(l.holder_span(9).unwrap().2, 3 * MB, "游标对齐到文件长度");
    // 续写剩余，账本恰好完成，不多不少。
    l.written(9, 0, 7 * MB);
    l.complete_span(9);
    assert!(l.is_complete());
    assert_eq!(l.done(), 10 * MB, "每字节恰好一次，不重叠不遗漏");
}

#[test]
fn resume_never_moves_cursor_backward() {
    let mut l = Ledger::new(0, 10 * MB);
    assert!(l.assign(0, 1));
    l.written(1, 0, 2 * MB);
    // 切尾把段终点从 10MB 缩到 4MB（游标 2MB 不动，holder 仍是 1）。
    l.shrink(1, 4 * MB);
    assert_eq!(l.holder_span(1).unwrap().2, 2 * MB);
    // 迟到的 Resumed 只报文件 1MB —— 不许把游标回退到 1MB。
    assert!(l.resume(1, 0, MB));
    assert_eq!(l.holder_span(1).unwrap().2, 2 * MB, "游标只进不退");
}

// ---- 重叠守护（防止两条 worker 写同一区间）----------------------------------------------------

#[test]
fn insert_unowned_rejects_overlapping_range() {
    let mut l = Ledger::new(0, 10 * MB);
    check_coverage(&l, 0, 10 * MB);
    // 起点不同但区间落在现有段内部 → 必须拒绝（这正是实测重叠分片的成因）。
    assert!(!l.insert_unowned(3 * MB, 6 * MB), "重叠尾巴不得入账");
    assert!(!l.insert_unowned(8 * MB, 12 * MB), "尾部相交也不得入账");
    check_coverage(&l, 0, 10 * MB); // 账本没被破坏
}

#[test]
fn cut_tail_then_insert_stays_disjoint() {
    let mut l = Ledger::new(0, 10 * MB);
    assert!(l.assign(0, 1));
    l.written(1, 0, 2 * MB);
    // 切尾：段缩到 [0,4MB)，尾巴 [4MB,10MB) —— 两段不重叠。
    let tail = l.shrink(1, 4 * MB);
    assert_eq!((tail.start, tail.end), (4 * MB, 10 * MB));
    assert!(l.insert_unowned(tail.start, tail.end), "合法尾巴可入账");
    check_coverage(&l, 0, 10 * MB);
    // 再想插一条与尾巴重叠的 → 拒绝。
    assert!(!l.insert_unowned(5 * MB, 7 * MB));
}

#[test]
fn late_written_event_does_not_hit_new_span() {
    let mut l = Ledger::new(0, 10 * MB);
    l.seed(vec![(0, 5 * MB), (5 * MB, 10 * MB)]);
    assert!(l.assign(0, 1));
    l.written(1, 0, 2 * MB);
    l.release(1);
    // 同一 holder 被派了另一个起点（5MB）的新段。
    assert!(l.assign(5 * MB, 1));
    // 迟到的旧段（起点 0）Written 到达：按 (holder,start) 匹配不到，作废。
    l.written(1, 0, 3 * MB);
    assert_eq!(l.holder_span(1), Some((5 * MB, 10 * MB, 5 * MB)), "新段游标未被错投推高");
    // 新段自己的写入正常推进。
    l.written(1, 5 * MB, 2 * MB);
    assert_eq!(l.holder_span(1).unwrap().2, 7 * MB);
}

// ---- 切尾后逐帧推进：游标恒等于已写字节，恰停在新终点 ---------------------------------------

#[test]
fn cut_then_frame_writes_stop_at_new_end_exactly() {
    let mut l = Ledger::new(0, 10 * MB);
    assert!(l.assign(0, 1));
    // 逐帧推进（4 帧 × 1MB）：游标每帧与已写字节同步。
    for i in 1..=4u64 {
        l.written(1, 0, MB);
        assert_eq!(l.holder_span(1).unwrap().2, i * MB, "游标 == 已写字节");
    }
    // 在 4MB 处切尾到 6MB：尾巴 [6,10) 交回，通道终点 6MB。
    let tail = l.shrink(1, 6 * MB);
    assert_eq!((tail.start, tail.end), (6 * MB, 10 * MB));
    assert!(l.insert_unowned(tail.start, tail.end));
    // 切尾后再来 3 帧恰好到新终点自停；越界帧被钳住。
    for _ in 0..3 {
        l.written(1, 0, MB);
    }
    assert_eq!(l.holder_span(1).unwrap().2, 6 * MB, "恰好写到切点，一帧不多");
    l.written(1, 0, MB);
    assert_eq!(l.holder_span(1).unwrap().2, 6 * MB, "越界写入被钳在终点");
    l.complete_span(1);
    check_coverage(&l, 0, 10 * MB);
    // 尾巴由别人接走收尾，总账恰好一次。
    assert!(l.assign(6 * MB, 2));
    l.written(2, 6 * MB, 4 * MB);
    l.complete_span(2);
    assert!(l.is_complete());
    assert_eq!(l.done(), 10 * MB);
}
