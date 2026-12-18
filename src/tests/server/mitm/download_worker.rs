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

fn test_source(label: &str) -> SourceStat {
    SourceStat {
        label: label.to_string(),
        base_url: "https://example.com/file.zip".to_string(),
        done: 0,
        alive: true,
        t1_ms: 0,
        t2_ms: 0,
        speed: 0.0,
        rates: Vec::new(),
        chans: Vec::new(),
        dying: false,
        waker: Arc::new(tokio::sync::Notify::new()),
    }
}

fn test_chan(id: u64, state: ChanState) -> ChanStat {
    ChanStat {
        id,
        state,
        in_flight: 0,
        assigned: None,
        cur_span: None,
        last_meter: None,
    }
}

fn stream_test_table() -> Arc<Mutex<TaskTable>> {
    let mut t = TaskTable::new();
    t.sources.push(test_source("测试"));
    t.alive_workers = 1;
    Arc::new(Mutex::new(t))
}

#[test]
fn chan_mut_locates_by_id_not_first() {
    let mut t = TaskTable::new();
    let mut src = test_source("源");
    src.chans.push(test_chan(5, ChanState::Idle));
    src.chans.push(test_chan(6, ChanState::Idle));
    t.sources.push(src);
    chan_mut(&mut t, 0, 6).unwrap().state = ChanState::Busy;
    assert!(t.sources[0].chans[0].state == ChanState::Idle);
    assert!(t.sources[0].chans[1].state == ChanState::Busy);
}

#[test]
fn dispatch_new_channel_returns_spawn_and_respects_cap() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    let mut src = test_source("源");
    src.speed = 1.0;
    src.t1_ms = 100;
    src.t2_ms = 50;
    src.chans.push(ChanStat {
        id: 1,
        state: ChanState::Busy,
        in_flight: 100_000,
        assigned: None,
        cur_span: None,
        last_meter: None,
    });
    t.sources.push(src);
    t.spans = vec![
        Span { start: 0, end: 1000, state: SpanState::Free },
        Span { start: 1000, end: 2000, state: SpanState::Free },
    ];
    let table = Arc::new(Mutex::new(t));
    let spawns = dispatch_free(&table, &log);
    assert_eq!(spawns.len(), 1, "一处新建通道只产出一个待启动任务");
    let t = table.lock().unwrap();
    assert_eq!(t.sources[0].chans.len(), 2);
    let new = &t.sources[0].chans[1];
    assert_eq!(new.id, spawns[0].1);
    assert!(new.state == ChanState::Dial);
    assert_eq!(new.assigned, Some((0, 1000)));
    assert!(t.spans[0].state == SpanState::Busy);
    assert_eq!(
        t.sources[0].chans[0].assigned,
        Some((1000, 2000)),
        "新通道拨号中不再重复新建，第二片排给既有忙碌通道"
    );
    drop(t);

    let mut t = TaskTable::new();
    t.dispatch_era = true;
    let mut src = test_source("源");
    src.speed = 1.0;
    for id in 1..=MAX_K as u64 {
        src.chans.push(ChanStat {
            id,
            state: ChanState::Busy,
            in_flight: 0,
            assigned: Some((0, 1)),
            cur_span: None,
            last_meter: None,
        });
    }
    t.sources.push(src);
    t.spans = vec![Span { start: 0, end: 1000, state: SpanState::Free }];
    let table = Arc::new(Mutex::new(t));
    let spawns = dispatch_free(&table, &log);
    assert!(spawns.is_empty(), "总通道数达到 MAX_K 不许再新建");
    let t = table.lock().unwrap();
    assert_eq!(t.sources[0].chans.len(), MAX_K);
    assert!(t.spans[0].state == SpanState::Free);
}

#[test]
fn kill_source_requeues_all_channel_spans_once() {
    let mut t = TaskTable::new();
    let mut src = test_source("源");
    src.chans.push(ChanStat {
        id: 1,
        state: ChanState::Busy,
        in_flight: 5,
        assigned: Some((10, 20)),
        cur_span: Some(0),
        last_meter: None,
    });
    src.chans.push(ChanStat {
        id: 2,
        state: ChanState::Dial,
        in_flight: 50,
        assigned: Some((20, 30)),
        cur_span: None,
        last_meter: None,
    });
    t.sources.push(src);
    t.spans = vec![
        Span { start: 0, end: 10, state: SpanState::Busy },
        Span { start: 10, end: 20, state: SpanState::Busy },
        Span { start: 20, end: 30, state: SpanState::Busy },
        Span { start: 30, end: 40, state: SpanState::Done },
    ];
    let n = kill_source(&mut t, 0).expect("首次判死");
    assert_eq!(n, 3, "在途片、排队片、拨号通道预派片都要回队");
    assert!(t.sources[0].dying);
    assert!(t.sources[0].chans.is_empty());
    assert!(t.spans[0].state == SpanState::Free);
    assert!(t.spans[1].state == SpanState::Free);
    assert!(t.spans[2].state == SpanState::Free);
    assert!(t.spans[3].state == SpanState::Done, "已完成片不被碰");
    // 已判死后再次触发不得重复回队：模拟片被别人领走后仍是 Busy
    t.spans[0].state = SpanState::Busy;
    assert!(kill_source(&mut t, 0).is_none());
    assert!(t.spans[0].state == SpanState::Busy, "重复判死不能抢走别人已领的片");
}

#[tokio::test]
async fn stream_writes_unknown_total_and_renames() {
    use bytes::Bytes;
    use http_body_util::BodyExt;

    let dir = std::env::temp_dir().join(format!("gitport-stream-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let table = stream_test_table();
    let body = upstream::BoxBody::new(
        http_body_util::Full::new(Bytes::from_static(b"tail")).map_err(std::io::Error::other),
    );
    let log: crate::util::LogFn = Arc::new(|_| {});
    let n = stream_to_file(
        body,
        Bytes::from_static(b"head"),
        0,
        Some("a.bin"),
        "https://example.com/fallback.zip",
        &dir.to_string_lossy(),
        &table,
        0,
        &log,
    )
    .await
    .expect("总长未知也应流式写完");
    assert_eq!(n, 8);
    assert_eq!(std::fs::read(dir.join("a.bin")).unwrap(), b"headtail");
    assert!(
        !dir.join(".a.bin.gitport-part").exists(),
        "临时文件改名后不应残留"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stream_length_mismatch_fails_without_leaving_file() {
    use bytes::Bytes;
    use http_body_util::BodyExt;

    let dir = std::env::temp_dir().join(format!("gitport-stream-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let table = stream_test_table();
    let body = upstream::BoxBody::new(
        http_body_util::Full::new(Bytes::from_static(b"tail")).map_err(std::io::Error::other),
    );
    let log: crate::util::LogFn = Arc::new(|_| {});
    let err = stream_to_file(
        body,
        Bytes::from_static(b"head"),
        999,
        Some("b.bin"),
        "https://example.com/fallback.zip",
        &dir.to_string_lossy(),
        &table,
        0,
        &log,
    )
    .await
    .expect_err("实收与总长不符应失败");
    assert!(err.contains("流式长度不符"), "错误应说明长度不符: {err}");
    assert!(!dir.join("b.bin").exists(), "失败不应留下目标文件");
    assert!(
        !dir.join(".b.bin.gitport-part").exists(),
        "失败应删掉临时文件"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
