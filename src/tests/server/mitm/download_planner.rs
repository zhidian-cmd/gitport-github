//! 段模型（动态切片调度）单测。移植自 misterdownloadmanager planner 的规格测试：
//! 对半分、认领/提交纪律、抢占、切尾巴、卡死判定；随机模拟用固定种子代替 proptest。

use super::*;
use std::time::Duration;

const MB: u64 = 1 << 20;

fn check_invariants(p: &Planner) {
    let mut expect = 0;
    let mut workers = std::collections::HashSet::new();
    for s in p.segments() {
        assert_eq!(s.start, expect, "段必须首尾相接: {:?}", p.segments());
        assert!(
            s.start <= s.cursor && s.cursor <= s.reserved && s.reserved <= s.end,
            "{s:?}"
        );
        assert!(s.start < s.end, "不允许空段: {s:?}");
        if let Some(w) = s.worker {
            assert!(workers.insert(w), "worker {w} 握着两段");
        }
        expect = s.end;
    }
    assert_eq!(expect, p.size());
}

#[test]
fn first_worker_gets_whole_file_second_splits_in_half() {
    let mut p = Planner::new(100 * MB, MB, 0);
    assert_eq!(
        p.assign(0, None),
        Some(Assignment {
            from: 0,
            to: 100 * MB,
            written: 0,
            preempted: None
        })
    );
    assert_eq!(
        p.assign(1, None),
        Some(Assignment {
            from: 50 * MB,
            to: 100 * MB,
            written: 0,
            preempted: None
        })
    );
    assert_eq!(p.segments()[0].end, 50 * MB);
    check_invariants(&p);
}

#[test]
fn head_done_is_never_fetched_again() {
    let mut p = Planner::new(10 * MB, MB, 8 * 1024);
    assert_eq!(p.downloaded(), 8 * 1024);
    let a = p.assign(0, None).unwrap();
    assert_eq!((a.from, a.written), (8 * 1024, 8 * 1024));
    check_invariants(&p);
}

#[test]
fn ramp_up_always_halves_the_largest() {
    let mut p = Planner::new(64 * MB, MB, 0);
    for w in 0..8 {
        p.assign(w, None).unwrap();
        check_invariants(&p);
    }
    let starts: Vec<u64> = p.segments().iter().map(|s| s.start / MB).collect();
    // 最大先切、同点取低位：0|32 → 0|16|32|48 → 0|8|16|24|32|40|48|56。
    assert_eq!(starts, vec![0, 8, 16, 24, 32, 40, 48, 56]);
}

#[test]
fn reassigned_segment_reports_the_bytes_already_written() {
    let mut p = Planner::new(10 * MB, MB, 0);
    p.assign(0, None).unwrap();
    assert_eq!(p.claim(0, 0, 3 * MB), Claim::Granted(3 * MB));
    assert_eq!(p.commit(0, 3 * MB), None);
    p.release(0); // 连接挂了
    let a = p.assign(0, None).unwrap();
    assert_eq!(
        (a.from, a.written),
        (3 * MB, 3 * MB),
        "续传点与它之前已在盘上的字节"
    );
    check_invariants(&p);
}

#[test]
fn finished_worker_takes_over_next_segment_not_yet_receiving() {
    let mut p = Planner::new(10 * MB, MB, 0);
    p.assign(0, None).unwrap(); // [0, 10)
    let a1 = p.assign(1, None).unwrap(); // [5, 10)，worker 1 还在建连
    assert_eq!(p.claim(0, 0, 5 * MB), Claim::Granted(5 * MB));
    assert_eq!(
        p.commit(0, 5 * MB),
        Some(5 * MB),
        "worker 0 到了段起点标记"
    );

    let a = p.assign(0, Some(5 * MB)).unwrap();
    assert_eq!(
        a,
        Assignment {
            from: a1.from,
            to: a1.to,
            written: 0,
            preempted: Some(1)
        }
    );
    assert_eq!(
        p.claim(1, a1.from, 1),
        Claim::Lost,
        "被抢占的 worker 必须重新领活"
    );
    check_invariants(&p);
}

#[test]
fn a_request_still_on_its_way_is_not_taken_over() {
    // 有爬坡宽限：还没收到首字节的连接先保住它的段，空闲的去切分。
    let grace = Duration::from_millis(60);
    let setup = || {
        let mut p = Planner::new(10 * MB, MB, 0);
        p.set_preempt_after(grace);
        p.assign(0, None).unwrap(); // [0, 10)
        p.assign(1, None).unwrap(); // [5, 10)，还没收到数据
        assert_eq!(p.claim(0, 0, 5 * MB), Claim::Granted(5 * MB));
        assert_eq!(p.commit(0, 5 * MB), Some(5 * MB));
        p
    };
    let mut p = setup();
    let a = p.assign(0, Some(5 * MB)).unwrap();
    assert_eq!(a.preempted, None, "worker 1 刚拿到它的段");
    check_invariants(&p);
    // 等过宽限期后，IDM 规则生效。
    let mut p = setup();
    std::thread::sleep(grace + Duration::from_millis(10));
    let a = p.assign(0, Some(5 * MB)).unwrap();
    assert_eq!(a.preempted, Some(1));
    check_invariants(&p);
}

#[test]
fn finished_worker_splits_largest_when_next_already_receiving() {
    let mut p = Planner::new(10 * MB, MB, 0);
    p.assign(0, None).unwrap();
    p.assign(1, None).unwrap(); // [5, 10)
    assert_eq!(p.claim(1, 5 * MB, 1024), Claim::Granted(1024)); // worker 1 在收数据
    p.claim(0, 0, 5 * MB);
    p.commit(0, 5 * MB);

    let a = p.assign(0, Some(5 * MB)).unwrap();
    assert_eq!(a.preempted, None);
    assert!(
        a.from > 5 * MB + 1024 && a.to == 10 * MB,
        "切 worker 1 的剩余部分: {a:?}"
    );
    check_invariants(&p);
}

#[test]
fn no_split_below_min_split() {
    let mut p = Planner::new(MB, MB, 0);
    assert!(p.assign(0, None).is_some());
    assert_eq!(p.assign(1, None), None, "两半都会小于 min_split");
}

#[test]
fn split_shortens_the_owner_who_then_finishes_early() {
    let align = 4096u64;
    let mut p = Planner::new(8 * MB, MB, 0);
    p.assign(0, None).unwrap();
    assert_eq!(p.claim(0, 0, MB), Claim::Granted(MB)); // reserved = 1MB，还没提交
    let a = p.assign(1, None).unwrap();
    assert_eq!(
        a.from,
        MB + 7 * MB / 2 - (MB + 7 * MB / 2) % align, // 未认领部分的一半
        "切点落在已认领边界"
    );
    p.commit(0, MB);
    // worker 0 要的比新边界之前剩下的多。
    assert_eq!(p.claim(0, MB, 100 * MB), Claim::Granted(a.from - MB));
    assert_eq!(p.commit(0, a.from), Some(a.from));
    check_invariants(&p);
}

#[test]
fn release_drops_uncommitted_claims() {
    let mut p = Planner::new(4 * MB, MB, 0);
    p.assign(0, None).unwrap();
    p.claim(0, 0, 3000);
    p.commit(0, 1000);
    p.release(0);
    assert_eq!(p.segments()[0].reserved, 1000);
    assert_eq!(
        p.assign(7, None).unwrap().from,
        1000,
        "从已提交的游标续传"
    );
}

#[test]
fn room_shrinks_when_split() {
    let mut p = Planner::new(8 * MB, MB, 0);
    p.assign(0, None).unwrap();
    assert_eq!(p.room(0, MB), Some(7 * MB));
    let a = p.assign(1, None).unwrap();
    assert_eq!(p.room(0, MB), Some(a.from - MB));
    assert_eq!(p.room(0, a.from + 5), Some(0));
    assert_eq!(p.room(9, 0), None);
}

#[test]
fn empty_file_is_complete() {
    let mut p = Planner::new(0, 1, 0);
    assert!(p.is_complete());
    assert_eq!(p.assign(0, None), None);
}

/// worker 0 亮出约 3.5MB/s；一次首字节约几十毫秒，切分必须给它留至少 100ms 的活才有意义。
#[test]
fn a_piece_its_connection_is_about_to_finish_is_not_split() {
    let shown = |rest: u64| {
        let mut p = Planner::new(MB + rest, 1024, 0);
        p.set_preempt_after(Duration::from_millis(50));
        p.assign(0, None).unwrap();
        assert_eq!(p.claim(0, 0, MB / 2), Claim::Granted(MB / 2));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(p.claim(0, MB / 2, MB / 2), Claim::Granted(MB / 2));
        p
    };
    let mut p = shown(64 * 1024);
    assert_eq!(p.assign(1, None), None, "剩 64KiB：约 20ms 就完了");
    check_invariants(&p);
    let mut p = shown(8 * MB);
    let a = p
        .assign(1, None)
        .expect("剩 8MiB：值得第二条连接");
    assert_eq!((a.from, a.to), (MB + 4 * MB, MB + 8 * MB));
    check_invariants(&p);
    // 还没亮出速度的段按全场节奏判（worker 0：5MiB 约 0.3s）。刚切下的段以前会被
    // 反复再切，一路切到 min_split。
    assert_eq!(p.claim(0, MB, 4 * MB), Claim::Granted(4 * MB));
    assert_eq!(p.commit(0, 5 * MB), Some(5 * MB));
    let a = p
        .assign(0, Some(5 * MB))
        .expect("按节奏 4MiB 约 0.25s，值得切");
    assert_eq!((a.from, a.to), (7 * MB, 9 * MB));
    let most = 2 * MB - 64 * 1024;
    assert_eq!(p.claim(1, 5 * MB, most), Claim::Granted(most));
    assert_eq!(p.claim(0, 7 * MB, 2 * MB), Claim::Granted(2 * MB));
    assert_eq!(p.commit(0, 9 * MB), Some(9 * MB));
    assert_eq!(
        p.assign(0, Some(9 * MB)),
        None,
        "剩 64KiB 按节奏 4ms 就完，不切"
    );
    check_invariants(&p);
}

// ---- 切尾巴（主循环 ect 体检/卡死检测的落点）--------------------------------------------------

#[test]
fn shed_tail_cuts_at_the_claimed_boundary_and_frees_the_rest() {
    let mut p = Planner::new(4 * MB, MB, 0);
    p.assign(0, None).unwrap(); // [0, 4)
    p.assign(1, None).unwrap(); // [2, 4)
    assert_eq!(p.claim(0, 0, 512 * 1024), Claim::Granted(512 * 1024));
    assert_eq!(p.commit(0, 512 * 1024), None);
    assert_eq!(p.claim(0, 512 * 1024, 512 * 1024), Claim::Granted(512 * 1024)); // 在写，未提交

    assert!(p.shed_tail(0), "切下尾巴");
    check_invariants(&p);
    // 原主的终点缩到已认领边界；尾巴 [1MB, 2MB) 变无主段（[2MB, 4MB) 本来就是 worker 1 的）。
    let end0 = p
        .segments()
        .iter()
        .find(|s| s.worker == Some(0))
        .map(|s| s.end);
    assert_eq!(end0, Some(MB));
    // 原主写到认领边界正好收尾。
    assert_eq!(p.claim(0, MB, 100 * MB), Claim::Granted(0));
    assert_eq!(p.commit(0, MB), Some(MB));
    // 空闲的 worker 领走尾巴。
    let a = p.assign(2, None).unwrap();
    assert_eq!((a.from, a.to), (MB, 2 * MB));
    check_invariants(&p);
}

#[test]
fn shed_tail_gives_back_a_segment_that_never_received() {
    let mut p = Planner::new(2 * MB, 1024, 0);
    p.assign(0, None).unwrap(); // [0, 2)
    p.assign(1, None).unwrap(); // [1, 2)，一个字节都没收到
    assert!(p.shed_tail(1), "整段退回");
    check_invariants(&p);
    assert_eq!(p.claim(1, MB, 1), Claim::Lost, "原主下次认领拿 Lost");
    let a = p.assign(2, None).unwrap();
    assert_eq!((a.from, a.to), (MB, 2 * MB));
    check_invariants(&p);
}

#[test]
fn shed_tail_refuses_when_nothing_to_give() {
    let mut p = Planner::new(MB, MB, 0);
    assert!(!p.shed_tail(0), "没握段");
    p.assign(0, None).unwrap();
    assert_eq!(p.claim(0, 0, MB), Claim::Granted(MB));
    p.commit(0, MB);
    assert!(!p.shed_tail(0), "尾巴已空（reserved == end）");
    check_invariants(&p);
}

// ---- 卡死判定 ----------------------------------------------------------------------------------

/// n 个 worker 各握一段且都刚认领过（在收数据），卡死线 `after`。
fn receiving(n: u32, after: Duration) -> Planner {
    let mut p = Planner::new(u64::from(n) * MB, 1024, 0);
    p.set_stall_after(after);
    p.assign(0, None).unwrap();
    for w in 1..n {
        p.assign(w, None).unwrap();
    }
    for w in 0..n {
        let start = p
            .segments()
            .iter()
            .find(|s| s.worker == Some(w))
            .unwrap()
            .start;
        assert_eq!(p.claim(w, start, 1024), Claim::Granted(1024));
    }
    p
}

/// worker `w` 当前段的下一个认领位置。
fn at(p: &Planner, w: u32) -> u64 {
    p.segments()
        .iter()
        .find(|s| s.worker == Some(w))
        .unwrap()
        .reserved
}

#[test]
fn a_silent_connection_is_stalled_only_while_others_receive() {
    let quiet = Duration::from_millis(40);
    let mut p = receiving(3, quiet);
    assert!(!p.stalled_tail(0), "刚收到字节");
    std::thread::sleep(quiet + Duration::from_millis(10));
    assert!(!p.stalled_tail(0), "全都静默：是线路断了，不是它卡了");
    assert_eq!(p.claim(1, at(&p, 1), 1024), Claim::Granted(1024));
    assert!(p.stalled_tail(0), "别人在收而它静默");
    assert!(!p.stalled_tail(1));
    assert!(!p.stalled_tail(9), "没有这个 worker");
}

#[test]
fn a_stalled_connection_is_judged_by_its_own_pauses() {
    // 平时就停顿很久的慢路径（比如代理镜像），一次寻常的停顿不算卡。
    let quiet = Duration::from_millis(20);
    let mut p = receiving(2, quiet);
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(p.claim(0, at(&p, 0), 1024), Claim::Granted(1024)); // 记下 60ms 的间隙
    std::thread::sleep(Duration::from_millis(70));
    assert_eq!(p.claim(1, at(&p, 1), 1024), Claim::Granted(1024));
    assert!(!p.stalled_tail(0), "70ms 不到它常态间隙 60ms 的 4 倍");
}

// ---- 新连接能领到什么 --------------------------------------------------------------------------

#[test]
fn work_for_new_prefers_unassigned_then_the_largest_half() {
    let mut p = Planner::new(10 * MB, MB, 0);
    // 开局整段无主：新连接整段领走。
    assert_eq!(p.work_for_new(), Some(10 * MB));
    p.assign(0, None).unwrap();
    assert_eq!(p.work_for_new(), Some(5 * MB), "被握住后只能切一半");
    p.assign(1, None).unwrap();
    assert_eq!(p.work_for_new(), Some(2 * MB + 512 * 1024), "最大段 5MB 的一半");
    check_invariants(&p);
    // 太小就不值得加人。
    let mut small = Planner::new(MB, MB, 0);
    small.assign(0, None).unwrap();
    assert_eq!(small.work_for_new(), None);
}

// ---- 起步均分 ----------------------------------------------------------------------------------

#[test]
fn spread_deals_equal_pieces_up_front() {
    let mut p = Planner::new(10 * MB, MB, 0);
    p.spread(4);
    check_invariants(&p);
    assert_eq!(p.segments().len(), 4, "预切 4 份");
    // 每条新连接一出生就领到自己那份，起点等距。
    let mut froms = Vec::new();
    for w in 0..4u32 {
        let a = p.assign(w, None).unwrap();
        froms.push(a.from);
        check_invariants(&p);
    }
    let step = 10 * MB / 4;
    assert_eq!(froms, vec![0, step, 2 * step, 3 * step]);
    // 预切份领完后，第 5 条连接仍按规则切最大段的一半（每份 2.5MB ≥ 2×min_split）；
    // 四份同大，取最低位——切的是第一份。
    let a5 = p.assign(4, None).unwrap();
    assert_eq!(a5.to, step, "同分取低位：切第一份的上半");
    assert!(a5.from >= step / 2, "切点在第一份后半: {}", a5.from);
    check_invariants(&p);
}

#[test]
fn spread_keeps_head_and_respects_min_split() {
    // 首片 8KB 已在盘上：首份保留游标，从 8KB 起续。
    let mut p = Planner::new(10 * MB, MB, 8 * 1024);
    p.spread(2);
    check_invariants(&p);
    let a = p.assign(0, None).unwrap();
    assert_eq!((a.from, a.written), (8 * 1024, 8 * 1024));
    // 每份低于 min_split 就少切：3MB / min 2MB 只切成 1 份。
    let mut small = Planner::new(3 * MB, 2 * MB, 0);
    small.spread(4);
    assert_eq!(small.segments().len(), 1, "切不动就保持整段");
    check_invariants(&small);
}

#[test]
fn spread_skips_when_owner_already_at_work() {
    let mut p = Planner::new(8 * MB, MB, 0);
    p.assign(0, None).unwrap();
    assert_eq!(p.claim(0, 0, MB), Claim::Granted(MB));
    p.commit(0, MB);
    p.spread(4);
    check_invariants(&p);
    // 已有 1 条在干：原段缩成首份，认领的字节不丢，其余新开无主段。
    assert_eq!(p.downloaded(), MB);
    assert_eq!(p.segments().len(), 4);
    let w0 = p
        .segments()
        .iter()
        .find(|s| s.worker == Some(0))
        .unwrap();
    assert_eq!(w0.cursor, MB, "已写盘的游标保留");
}

// ---- 水位填充再平衡 + 僵尸判定辅助 --------------------------------------------------------------

#[test]
fn rebalance_cuts_only_overloaded_channels() {
    // 两条通道速度 1:3，总剩余 40MB：理想份额 10:30。
    // 慢的握 30MB（超 10×1.3）该切；快的握 8MB（少于份额）不动。
    let cands = vec![(0u32, 1000.0, 30 * MB), (1u32, 3000.0, 8 * MB)];
    assert_eq!(plan_rebalance(&cands, 40 * MB, 1.3), vec![0]);
}

#[test]
fn rebalance_spares_proportional_and_fast_channels() {
    // 速度相等、份额相等：都不切。
    let equal = vec![(0u32, 1000.0, 10 * MB), (1u32, 1000.0, 10 * MB)];
    assert!(plan_rebalance(&equal, 20 * MB, 1.3).is_empty());
    // 恰好等于 1.3 倍：不切（严格大于才切）。
    let at_line = vec![(0u32, 1000.0, 13 * MB), (1u32, 1000.0, 7 * MB)];
    assert!(plan_rebalance(&at_line, 20 * MB, 1.3).is_empty());
}

#[test]
fn rebalance_single_channel_and_stranded_work_never_cut() {
    // 一条通道没得分（没人可让）。
    let alone = vec![(0u32, 1000.0, 50 * MB)];
    assert!(plan_rebalance(&alone, 50 * MB, 1.3).is_empty());
    // 大量无主段把每份理想量摊大：在跑的都不超载，不切（无主段由加派通道领）。
    let small = vec![(0u32, 1000.0, 5 * MB), (1u32, 1000.0, 5 * MB)];
    assert!(plan_rebalance(&small, 100 * MB, 1.3).is_empty());
    // 全零速度：无法判断，不切。
    let zero = vec![(0u32, 0.0, 10 * MB), (1u32, 0.0, 10 * MB)];
    assert!(plan_rebalance(&zero, 20 * MB, 1.3).is_empty());
}

#[test]
fn held_since_tracks_assignment_start() {
    let mut p = Planner::new(2 * MB, 1024, 0);
    assert_eq!(p.held_since(0), None, "没握段");
    p.assign(0, None).unwrap();
    let t = p.held_since(0).expect("握段后有起点");
    assert!(t.elapsed() < Duration::from_secs(1));
    p.release(0);
    assert_eq!(p.held_since(0), None, "释放后没了");
}

// ---- 固定种子随机模拟：每个字节恰好被写一次，且总能下完 ----------------------------------------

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

#[derive(Default, Clone)]
struct Sim {
    pos: Option<u64>,
    pending: Option<(u64, u64)>,
    after: Option<u64>,
}

struct World {
    p: Planner,
    written: Vec<bool>,
    w: Vec<Sim>,
}

impl World {
    fn write(&mut self, from: u64, n: u64) {
        for b in from..from + n {
            assert!(!self.written[b as usize], "字节 {b} 被写了两次");
            self.written[b as usize] = true;
        }
    }

    fn commit(&mut self, w: u32) {
        let s = &mut self.w[w as usize];
        if let Some((pos, n)) = s.pending.take() {
            s.pos = Some(pos + n);
            if let Some(end) = self.p.commit(w, pos + n) {
                s.after = Some(end);
                s.pos = None;
            }
        }
    }

    fn apply(&mut self, op: Op) {
        match op {
            Op::Assign(w) => {
                self.commit(w);
                let after = self.w[w as usize].after.take();
                self.w[w as usize].pos = self.p.assign(w, after).map(|a| a.from);
            }
            Op::Claim(w, n) => {
                let s = self.w[w as usize].clone();
                if let (Some(pos), None) = (s.pos, s.pending) {
                    match self.p.claim(w, pos, n) {
                        Claim::Granted(k) => {
                            self.write(pos, k);
                            self.w[w as usize].pending = Some((pos, k));
                        }
                        Claim::Lost => self.w[w as usize].pos = None,
                    }
                }
            }
            Op::Commit(w) => self.commit(w),
            Op::Release(w) => {
                // 模拟写盘失败：认领的字节没到盘上。
                if let Some((pos, n)) = self.w[w as usize].pending.take() {
                    for b in pos..pos + n {
                        self.written[b as usize] = false;
                    }
                }
                self.p.release(w);
                self.w[w as usize] = Sim::default();
            }
        }
        check_invariants(&self.p);
    }

    fn finish(&mut self) {
        for _ in 0..200_000 {
            if self.p.is_complete() {
                break;
            }
            for w in 0..8u32 {
                self.commit(w);
                if self.w[w as usize].pos.is_none() {
                    self.apply(Op::Assign(w));
                }
                self.apply(Op::Claim(w, 4096));
                self.commit(w);
            }
        }
        assert!(self.p.is_complete(), "卡住了: {:?}", self.p.segments());
        assert!(self.written.iter().all(|b| *b), "每个字节都写了");
        assert_eq!(self.p.downloaded(), self.p.size());
    }
}

enum Op {
    Assign(u32),
    Claim(u32, u64),
    Commit(u32),
    Release(u32),
}

#[test]
fn random_workers_write_every_byte_exactly_once() {
    for seed in 1..=8u64 {
        let mut rng = Lcg(seed);
        let size = 1 + rng.next() % 60_000;
        let min_split = 1 + rng.next() % 3000;
        let mut world = World {
            p: Planner::new(size, min_split, 0),
            written: vec![false; size as usize],
            w: vec![Sim::default(); 8],
        };
        let ops = 300;
        for _ in 0..ops {
            let pick = rng.next() % 100;
            let w = (rng.next() % 8) as u32;
            let op = if pick < 25 {
                Op::Assign(w)
            } else if pick < 70 {
                Op::Claim(w, 1 + rng.next() % 5000)
            } else if pick < 90 {
                Op::Commit(w)
            } else {
                Op::Release(w)
            };
            world.apply(op);
        }
        world.finish();
    }
}
