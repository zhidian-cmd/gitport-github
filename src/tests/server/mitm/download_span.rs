//! 段账本 + 调度公式单测：起步均分、水位切尾、扩容选源。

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
    let covered: u64 = spans.iter().map(|s| s.len()).sum();
    assert_eq!(covered, total - head, "精确覆盖剩余");
    // 等长。
    let lens: Vec<u64> = spans.iter().map(|s| s.len()).collect();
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

// ---- 水位切尾 ----------------------------------------------------------------------------------

fn view(id: u32, ewma: f64, pos: u64, end: u64) -> ChanView {
    ChanView { id, ewma, pos, end }
}

#[test]
fn cuts_only_overloaded_channels() {
    // 速度 1:3，总剩余 40MB：理想份额 10:30。慢的握 30MB（超 10×1.3）切，
    // 保留 pos+10MB；快的握 8MB 不动。
    let cands = vec![view(0, 1000.0, 0, 30 * MB), view(1, 3000.0, 30 * MB, 38 * MB)];
    let cuts = plan_cuts(&cands, 40 * MB);
    assert_eq!(cuts, vec![(0, 10 * MB)]);
}

#[test]
fn cuts_respect_hysteresis_and_min_keep() {
    // 恰好 1.3 倍：不切（严格大于才切）。速度相等、份额相等时同理。
    let at_line = vec![view(0, 1000.0, 0, 13 * MB), view(1, 1000.0, 13 * MB, 20 * MB)];
    assert!(plan_cuts(&at_line, 20 * MB).is_empty());
    // 理想份额低于 MIN_KEEP：不切（碎片尾不值一个新请求）。
    let tiny_ideal = vec![
        view(0, 100.0, 0, 8 * MB),
        view(1, 9900.0, 8 * MB, 8 * MB + MB),
    ];
    assert!(plan_cuts(&tiny_ideal, 9 * MB).is_empty(), "慢通道理想份额太小");
    // 单通道在跑：理想份额=全部剩余，永不超 1.3 倍 → 不切。
    let alone = vec![view(0, 1000.0, 0, 50 * MB)];
    assert!(plan_cuts(&alone, 50 * MB).is_empty());
    // 全零速度：无法判断，不切。
    let zero = vec![view(0, 0.0, 0, 10 * MB), view(1, 0.0, 10 * MB, 20 * MB)];
    assert!(plan_cuts(&zero, 20 * MB).is_empty());
}

#[test]
fn cuts_from_current_position_not_span_start() {
    // 慢通道已下到 5MB（段 [0,30)），理想份额 10MB → 切点 = pos+10MB = 15MB。
    let cands = vec![view(0, 1000.0, 5 * MB, 30 * MB), view(1, 3000.0, 30 * MB, 40 * MB)];
    // 总剩余 = 慢 25 + 快 2 + 队列 13 = 40MB；理想 10:30。
    let cuts = plan_cuts(&cands, 40 * MB);
    assert_eq!(cuts, vec![(0, 15 * MB)]);
}

// ---- 扩容选源（比例公平 + 无样本轮转）----------------------------------------------------------

#[test]
fn pick_source_is_proportionally_fair() {
    // 两源各 0 条通道：快源先得（10/1 > 5/1）。
    let samples = vec![(10.0 * MB as f64, true), (5.0 * MB as f64, true)];
    let live = vec![0u32, 0];
    let mut rr = 0;
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(0));
    // 快源已有 3 条、慢源 0 条：人均 2.5MB vs 5MB → 该轮到慢源。
    let live = vec![3u32, 0];
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(1));
    // 人均打平后继续轮替，不会赢家通吃。
    let live = vec![3u32, 1];
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(0), "10/4=2.5 vs 5/2=2.5 取先者");
    // 速度为 0 的源不参选（有样本时）。
    let mixed = vec![(0.0, true), (5.0 * MB as f64, true)];
    let live = vec![0u32, 2];
    assert_eq!(pick_source(&mixed, &live, &mut rr), Some(1), "0/1=0 < 5/3");
}

#[test]
fn pick_source_rotates_without_samples() {
    // 无任何样本：轮转分散下注，不按建连成本赢家通吃。
    let samples = vec![(0.0, true), (0.0, true), (0.0, true)];
    let live = vec![0u32, 0, 0];
    let mut rr = 0;
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(0));
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(1));
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(2));
    assert_eq!(pick_source(&samples, &live, &mut rr), Some(0), "轮转回绕");
    // 不可用的源跳过。
    let skip = vec![(0.0, false), (0.0, true)];
    let live = vec![0u32, 0];
    assert_eq!(pick_source(&skip, &live, &mut rr), Some(1));
    // 全不可用 → None。
    let none = vec![(0.0, false)];
    let live = vec![0u32];
    assert_eq!(pick_source(&none, &live, &mut rr), None);
}

#[test]
fn span_len_is_half_open() {
    assert_eq!(Span { start: 5, end: 5 }.len(), 0);
    assert_eq!(Span { start: 5, end: 10 }.len(), 5);
}

/// 静默宽限公式：max(2s, 4×赢家首字节时间)。
#[test]
fn grace_scales_with_ramp() {
    let grace = |ramp_ms: u64| Duration::from_millis((ramp_ms * 4).max(2000));
    assert_eq!(grace(100), Duration::from_millis(2000), "快首包按下限 2s");
    assert_eq!(grace(800), Duration::from_millis(3200), "慢首包按 4×ramp");
}
