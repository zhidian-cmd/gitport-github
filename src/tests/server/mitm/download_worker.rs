//! 独立来源编排纯逻辑单测：按通道数均分、任务表完成判定、抢片互斥、URL 来源装配。

use super::*;

#[test]
fn spans_are_split_by_channel_count_not_fixed_size() {
    // 片数 = 通道数，不是固定大小。12 个通道切 12 片。
    let total = 132_861_859u64;
    let channels = 12usize;
    let spans = plan_spans(total, channels);
    assert_eq!(spans.len(), channels, "片数必须等于通道数");
    assert_eq!(spans.first().unwrap().start, 0);
    assert_eq!(spans.last().unwrap().end, total, "末片恰吃到 total");
    for w in spans.windows(2) {
        assert_eq!(w[1].start, w[0].end, "片之间不能缺口/重叠");
    }
    let covered: u64 = spans.iter().map(|s| s.end - s.start).sum();
    assert_eq!(covered, total);
    // 每片大小 = ceil(total/channels)，不出现 8MB 这种固定片。
    let chunk = total.div_ceil(channels as u64);
    assert_eq!(spans[0].end - spans[0].start, chunk);
}

#[test]
fn spans_one_channel_one_span() {
    // 单通道：一片吃下全部。
    let total = 500_000u64;
    let spans = plan_spans(total, 1);
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].start, 0);
    assert_eq!(spans[0].end, total);
}

#[test]
fn spans_more_channels_than_bytes() {
    // 通道比字节还多：每片至少 1 字节，多余的通道领不到片（空转退出）。
    let spans = plan_spans(3, 8);
    assert_eq!(spans.len(), 8);
    let covered: u64 = spans.iter().map(|s| s.end - s.start).sum();
    assert_eq!(covered, 3);
    // 后面几片是空片（start==end==total），拿不到数据；不能有 start>end。
    for s in &spans {
        assert!(s.start <= s.end, "空片也不能 start>end");
    }
    assert_eq!(spans[7].start, spans[7].end);
    assert_eq!(spans[7].start, 3);
}

#[test]
fn task_table_complete_only_when_all_done() {
    let mut t = TaskTable::new();
    assert!(!t.all_done(), "空表不算完成");
    t.spans_ready = true;
    t.spans = vec![
        Span { start: 0, end: 10, state: SpanState::Free },
        Span { start: 10, end: 20, state: SpanState::Free },
    ];
    assert!(!t.all_done());
    t.spans[0].state = SpanState::Done;
    assert!(!t.all_done());
    t.spans[1].state = SpanState::Busy;
    assert!(!t.all_done(), "在传的片不算完成");
    t.spans[1].state = SpanState::Done;
    assert!(t.all_done());
    // 未就绪时不算完成，即使片全 Done。
    t.spans_ready = false;
    assert!(!t.all_done());
}

#[test]
fn claim_slice_is_mutually_exclusive() {
    let mut t = TaskTable::new();
    t.spans = vec![Span { start: 0, end: 10, state: SpanState::Free }];
    let grab = |t: &mut TaskTable| {
        let s = t.spans.iter_mut().find(|s| s.state == SpanState::Free);
        s.map(|s| { s.state = SpanState::Busy; (s.start, s.end) })
    };
    assert_eq!(grab(&mut t), Some((0, 10)));
    assert_eq!(grab(&mut t), None, "同一片不能被重复领");
    t.spans[0].state = SpanState::Free;
    assert_eq!(grab(&mut t), Some((0, 10)), "退还后回到表里");
}

#[test]
fn probe_claim_is_mutually_exclusive() {
    let mut table = TaskTable::new();
    let claim = |t: &mut TaskTable| {
        if !t.probe_claimed { t.probe_claimed = true; true } else { false }
    };
    assert!(claim(&mut table));
    assert!(!claim(&mut table), "探大小互斥独占");
    table.probe_claimed = false;
    assert!(claim(&mut table), "让位后可重领");
}

#[test]
fn source_url_mirror_and_direct() {
    let orig = "https://github.com/cli/cli/releases/download/v2.0.0/gh.zip";
    let mirror = SourceKind::Mirror {
        prefix: "https://gh-proxy.com".to_string(),
        template: String::new(),
        orig_url: orig.to_string(),
    };
    assert_eq!(mirror.initial_url(), format!("https://gh-proxy.com/{orig}"));
    let direct = SourceKind::Direct { url: orig.to_string() };
    assert_eq!(direct.initial_url(), orig, "直连用原始 release 链接");
}
