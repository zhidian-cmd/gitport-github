//! 段账本 + 调度公式单测：起步均分、修正切尾（min_ect+0.8）、扩容选源。

use super::*;
use std::time::Duration;

const MB: u64 = 1 << 20;

// ---- 起步均分 ----------------------------------------------------------------------------------

#[test]
fn deal_spans_covers_remaining_equally() {
    // 8KB 首片后剩 10MB−8KB，4 段：前 3 段等长，末段带零头吃到 total。
    let head = 8 * 1024u64;
    let total = 10 * MB;
    let spans = deal_spans(head, total, 4);
    assert_eq!(spans.len(), 4);
    assert_eq!(spans[0].start, head, "首段从首片之后起");
    assert_eq!(spans[3].end, total, "末段吃到总长");
    // 首尾相接、无缝覆盖。
    for w in spans.windows(2) {
        assert_eq!(w[0].end, w[1].start, "段必须首尾相接");
    }
    let covered: u64 = spans.iter().map(|s| s.end - s.start).sum();
    assert_eq!(covered, total - head, "精确覆盖剩余");
    // 等长。
    let lens: Vec<u64> = spans.iter().map(|s| s.end - s.start).collect();
    assert!(lens[..3].iter().all(|l| *l == lens[0]), "前段等长: {lens:?}");
    assert!(lens[3] >= lens[0], "末段带零头不小于等长: {lens:?}");
}

#[test]
fn deal_spans_edges() {
    // 单段。
    let one = deal_spans(8 * 1024, 10 * MB, 1);
    assert_eq!(one.len(), 1);
    assert_eq!((one[0].start, one[0].end), (8 * 1024, 10 * MB));
    // 剩余不足以每源 1 字节 → 退化一段。
    let tiny = deal_spans(8 * 1024, 8 * 1024 + 5, 11);
    assert_eq!(tiny.len(), 1);
    assert_eq!((tiny[0].start, tiny[0].end), (8 * 1024, 8 * 1024 + 5));
    // 零剩余 → 空。
    assert!(deal_spans(100, 100, 4).is_empty());
}

// ---- 修正切尾（min_ect + 0.8 豁免线）----------------------------------------------------------

fn view(id: u32, speed: f64, pos: u64, end: u64) -> ChanView {
    ChanView { id, speed, pos, remain: end - pos }
}

#[test]
fn cuts_exempt_within_slack_of_fastest() {
    // 三通道速度同为 1MB/s：min_ect = 200KB÷1MB/s = 0.1953125s，豁免线 ≈ 0.9953s。
    // ect 0.195s 与 0.805s（≤豁免线）豁免；ect 2s 的切到 pos + 0.9953×1MB = 2092236。
    let cands = vec![
        view(0, MB as f64, 0, 200 * 1024),
        view(1, MB as f64, 200 * 1024, MB),
        view(2, MB as f64, MB, 3 * MB),
    ];
    let cuts = plan_cuts(&cands);
    assert_eq!(cuts, vec![(2, 2_092_236)]);
}

#[test]
fn cuts_slow_to_min_ect_plus_slack() {
    // 慢通道 ect 远超豁免线：切到 pos + (min_ect+0.8)×速度。
    // A: 100KB/s 持 8MB → ect 80s；B: 10MB/s 持 1MB → ect 0.1s。
    // 豁免线 = 0.9s → A 切到 pos + 0.9×100KB = 90KB。
    let cands = vec![
        view(0, 100.0 * 1024.0, 0, 8 * MB),
        view(1, 10.0 * MB as f64, 8 * MB, 9 * MB),
    ];
    let cuts = plan_cuts(&cands);
    assert_eq!(cuts, vec![(0, 90 * 1024)]);
}

#[test]
fn single_channel_never_cuts() {
    // 单通道自身 ect 即全场最小 → 恒豁免，再臃肿也不切自己。
    let alone = vec![view(0, 1000.0, 0, 50 * MB)];
    assert!(plan_cuts(&alone).is_empty());
    // 全零速度：无法判断，不切。
    let zero = vec![view(0, 0.0, 0, 10 * MB), view(1, 0.0, 10 * MB, 20 * MB)];
    assert!(plan_cuts(&zero).is_empty());
}

#[test]
fn trickle_straggler_still_cut() {
    // 慢通道持大段：必被切、只留豁免线份——没有字节下限，
    // 涓流钉死大段是 97.2% 停滞的根因，min_ect 锚定从构造上消灭它。
    let straggler = vec![
        view(0, 100.0 * 1024.0, 0, 8 * MB),
        view(1, 9900.0 * 1024.0, 8 * MB, 9 * MB),
    ];
    let cuts = plan_cuts(&straggler);
    assert_eq!(cuts.len(), 1, "慢通道被切，快通道不动: {cuts:?}");
    assert!(cuts[0].0 == 0, "切的是慢通道");
    assert!(cuts[0].1 > 0, "切点在慢通道已写位置之后");
    assert!(cuts[0].1 < 256 * 1024, "只留豁免线份(≈100KB)，大段交出去: {cuts:?}");
}

#[test]
fn cuts_from_current_position_not_span_start() {
    // 切点从已写位置起算：A 已下到 5MB（段 [0,30)），豁免线份 4.2MB → 切点 = 5+4.2 = 9.2MB。
    let cands = vec![view(0, MB as f64, 5 * MB, 30 * MB), view(1, 3.0 * MB as f64, 30 * MB, 40 * MB)];
    // min_ect = B 的 10MB÷3MB/s ≈ 3.33s，豁免线 ≈ 4.13s → A 切到 5MB + 4.13MB。
    let cuts = plan_cuts(&cands);
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].0, 0);
    let expect = 5 * MB + (4.133_333 * MB as f64) as u64;
    assert!((cuts[0].1 as i64 - expect as i64).abs() < 4096, "切点 ≈ 9.13MB: {:?}", cuts);
}

// ---- 派发公式（所有空闲 + 所有未建立一起比 ect）------------------------------------------------

#[test]
fn dispatch_prefers_fastest_idle_over_building() {
    // 块 10MB：空闲通道 5MB/s → ect 2s；未建立源 10MB/s + 建连500ms + 爬坡0 → ect 1.5s。
    // 未建立更快 → 建新。
    let idle = vec![(0u32, 5.0 * MB as f64, 0)];
    let build = vec![(0usize, 10.0 * MB as f64, 0, 500)];
    assert_eq!(plan_dispatch(10 * MB, &idle, &build, &[]), Some(Assignee::Build(0)));
    // 空闲通道 20MB/s → ect 0.5s，快过建新 → 接力不建。
    let idle = vec![(0u32, 20.0 * MB as f64, 0)];
    assert_eq!(plan_dispatch(10 * MB, &idle, &build, &[]), Some(Assignee::Chan(0)));
}

#[test]
fn dispatch_picks_fastest_idle() {
    // 两条空闲：3MB/s 和 5MB/s → 5MB/s 的 ect 小，给快的。
    let idle = vec![(0u32, 3.0 * MB as f64, 0), (1u32, 5.0 * MB as f64, 0)];
    assert_eq!(plan_dispatch(10 * MB, &idle, &[], &[]), Some(Assignee::Chan(1)));
    // 同速比爬坡：带 500ms 爬坡的 ect 高，输给无爬坡的。
    let idle = vec![(0u32, 5.0 * MB as f64, 500), (1u32, 5.0 * MB as f64, 0)];
    assert_eq!(plan_dispatch(10 * MB, &idle, &[], &[]), Some(Assignee::Chan(1)));
}

#[test]
fn dispatch_skips_unsampled_candidates() {
    // 无样本（速度 0）的候选不参选——不用假速度。
    let idle = vec![(0u32, 0.0, 0)];
    let build = vec![(0usize, 0.0, 0, 0)];
    let busy = vec![(2u32, 0.0, 0)];
    assert_eq!(plan_dispatch(10 * MB, &idle, &build, &busy), None, "全无样本 → 等下轮");
    // 有样本的照常参选。
    let idle = vec![(0u32, 0.0, 0)];
    let build = vec![(0usize, 5.0 * MB as f64, 0, 0)];
    assert_eq!(plan_dispatch(10 * MB, &idle, &build, &[]), Some(Assignee::Build(0)));
}

#[test]
fn dispatch_small_piece_prefers_idle_over_dial() {
    // 碎尾 100KB：新建要付建连 1s（ect ≈ 1.02s），空闲 5MB/s 接力只要 0.02s → 空闲。
    let idle = vec![(0u32, 5.0 * MB as f64, 0)];
    let build = vec![(0usize, 10.0 * MB as f64, 0, 1000)];
    assert_eq!(
        plan_dispatch(100 * 1024, &idle, &build, &[]),
        Some(Assignee::Chan(0))
    );
    // 没有空闲时：即使碎尾，未建立也是唯一候选（建了连接还能继续吃后续块）。
    let build = vec![(0usize, 10.0 * MB as f64, 0, 1000)];
    assert_eq!(
        plan_dispatch(100 * 1024, &[], &build, &[]),
        Some(Assignee::Build(0))
    );
}

#[test]
fn dispatch_busy_queue_beats_build_for_small_piece() {
    // 极小片 + 无空闲：排队在忙碌快通道身上（在途小）远胜建连——
    // 忙碌 ect = (块+在途)÷速度，爬坡已在途记 0。
    let build = vec![(0usize, 10.0 * MB as f64, 0, 900)];
    let busy = vec![(7u32, 4.0 * MB as f64, 256 * 1024)];
    assert_eq!(
        plan_dispatch(100 * 1024, &[], &build, &busy),
        Some(Assignee::Queue)
    );
    // 忙碌通道在途大时排队不值，建连胜。
    let busy = vec![(7u32, 4.0 * MB as f64, 8 * MB)];
    assert_eq!(
        plan_dispatch(100 * 1024, &[], &build, &busy),
        Some(Assignee::Build(0))
    );
    // 空闲通道永远先于排队（同速下排队 ect 恒多一个在途）。
    let idle = vec![(1u32, 4.0 * MB as f64, 0)];
    let busy = vec![(7u32, 4.0 * MB as f64, 256 * 1024)];
    assert_eq!(
        plan_dispatch(100 * 1024, &idle, &[], &busy),
        Some(Assignee::Chan(1))
    );
}

#[test]
fn expand_floor_is_startup_cost_times_speed() {
    // 地板 = (拨号+爬坡)×速度：500ms+500ms 启动、1MB/s → 1 秒的活，
    // 尾巴低于 1MB 不值一次握手；无启动成本时地板为 0。
    assert_eq!(expand_min_remain(500, 500, MB as f64), MB);
    assert_eq!(expand_min_remain(0, 0, MB as f64), 0);
}

#[test]
fn span_is_half_open() {
    let a = Span { start: 5, end: 5 };
    let b = Span { start: 5, end: 10 };
    assert_eq!(a.end - a.start, 0, "空段");
    assert_eq!(b.end - b.start, 5);
}

/// 静默宽限公式：max(2s, 4×赢家首字节时间)。
#[test]
fn grace_scales_with_ramp() {
    let grace = |ramp_ms: u64| Duration::from_millis((ramp_ms * 4).max(2000));
    assert_eq!(grace(100), Duration::from_millis(2000), "快首包按下限 2s");
    assert_eq!(grace(800), Duration::from_millis(3200), "慢首包按 4×ramp");
}
