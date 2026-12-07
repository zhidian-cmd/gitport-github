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

// ---- 扩容选源 ----------------------------------------------------------------------------------

#[test]
fn pick_source_prefers_fast_and_cheap() {
    // 块 10MB：源0 速度 10MB/s 建连 500ms → ect 1.5s；源1 速度 5MB/s 建连 0 → ect 2s。
    // 快且便宜者胜。
    let sources = vec![
        SourceView { speed: 10.0 * MB as f64, dial_ms: 500, ramp_ms: 0, usable: true },
        SourceView { speed: 5.0 * MB as f64, dial_ms: 0, ramp_ms: 0, usable: true },
    ];
    assert_eq!(pick_source(&sources, 10 * MB), Some(0));
    // 建连太贵盖过速度优势：块只有 1MB 时源0 ect 0.6s vs 源1 0.2s。
    assert_eq!(pick_source(&sources, MB), Some(1));
    // fail 超限的源不参选。
    let dead_first = vec![
        SourceView { speed: 100.0, dial_ms: 0, ramp_ms: 0, usable: false },
        SourceView { speed: 1.0, dial_ms: 0, ramp_ms: 0, usable: true },
    ];
    assert_eq!(pick_source(&dead_first, MB), Some(1));
    // 全不可用 → None。
    let none = vec![SourceView { speed: 1.0, dial_ms: 0, ramp_ms: 0, usable: false }];
    assert_eq!(pick_source(&none, MB), None);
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
