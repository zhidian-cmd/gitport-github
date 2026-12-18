//! 独立来源编排纯逻辑单测：区间均分、待派队列弹出/回队、抢探路、派发通知、来源收口、URL 装配。

use super::*;

#[test]
fn spans_are_split_by_channel_count_not_fixed_size() {
    // 片数 = 通道数，不是固定大小。12 个通道切 12 片。
    let total = 132_861_859u64;
    let channels = 12usize;
    let spans = plan_spans(total, channels);
    assert_eq!(spans.len(), channels, "片数必须等于通道数");
    assert_eq!(spans.first().unwrap().0, 0);
    assert_eq!(spans.last().unwrap().1, total, "末片恰吃到 total");
    for w in spans.windows(2) {
        assert_eq!(w[1].0, w[0].1, "片之间不能缺口/重叠");
    }
    let covered: u64 = spans.iter().map(|(s, e)| e - s).sum();
    assert_eq!(covered, total);
    // 每片大小 = ceil(total/channels)，不出现 8MB 这种固定片。
    let chunk = total.div_ceil(channels as u64);
    assert_eq!(spans[0].1 - spans[0].0, chunk);
}

#[test]
fn spans_one_channel_one_span() {
    // 单通道：一片吃下全部。
    let total = 500_000u64;
    let spans = plan_spans(total, 1);
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0], (0, total));
}

#[test]
fn spans_more_channels_than_bytes_skips_empty_ranges() {
    // 通道比字节还多：只产出有字节的区间，空片直接丢弃。
    let spans = plan_spans(3, 8);
    assert_eq!(spans.len(), 3);
    assert_eq!(spans, vec![(0, 1), (1, 2), (2, 3)]);
    let covered: u64 = spans.iter().map(|(s, e)| e - s).sum();
    assert_eq!(covered, 3);
}

#[test]
fn plan_with_head_covers_prefix_without_overlap() {
    // 探路首包已写 part(0)：首片必须从 0 起盖住这段，其余区间首尾相接吃到总长。
    let total = 100u64;
    let spans = plan_spans_with_head(total, 4, 30);
    assert_eq!(spans[0].0, 0);
    assert!(spans[0].1 >= 30, "首片必须盖住探路首包");
    assert_eq!(spans.last().unwrap().1, total);
    for w in spans.windows(2) {
        assert_eq!(w[1].0, w[0].1, "区间不能缺口/重叠");
    }
    let covered: u64 = spans.iter().map(|(s, e)| e - s).sum();
    assert_eq!(covered, total);
    // 首包已经吃完整文件：只剩一个零下载区间（通道打开发现已有长度直接完成）。
    assert_eq!(plan_spans_with_head(total, 4, total), vec![(0, total)]);
}

#[test]
fn pending_pop_removes_span_and_requeue_restores_it() {
    let mut t = TaskTable::new();
    t.pending.push_back((0, 10));
    t.pending.push_back((10, 20));
    let got = t.pending.pop_front();
    assert_eq!(got, Some((0, 10)), "弹出即从队列消失");
    assert_eq!(t.pending.len(), 1);
    t.pending.push_back(got.unwrap());
    assert_eq!(t.pending.len(), 2, "回队原样推回");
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

fn test_source_with_rx(
    label: &str,
) -> (
    SourceStat,
    tokio::sync::mpsc::UnboundedReceiver<DispatchMsg>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    (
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
            tx,
        },
        rx,
    )
}

fn test_source(label: &str) -> SourceStat {
    let (src, rx) = test_source_with_rx(label);
    drop(rx);
    src
}

fn test_chan(id: u64, state: ChanState) -> ChanStat {
    ChanStat {
        id,
        state,
        in_flight: 0,
        spans: Vec::new(),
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
fn dispatch_new_channel_sends_message_only() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    let (mut src, mut rx) = test_source_with_rx("源");
    src.speed = 1.0;
    src.t1_ms = 100;
    src.t2_ms = 50;
    src.chans.push(ChanStat {
        id: 1,
        state: ChanState::Busy,
        in_flight: 100_000,
        spans: vec![(0, 1000)],
    });
    t.sources.push(src);
    t.pending.push_back((0, 1000));
    let table = Arc::new(Mutex::new(t));
    dispatch_free(&table, &log);
    let msg = rx.try_recv().expect("应给来源发一条指令");
    assert_eq!(msg.span, (0, 1000));
    assert!(matches!(msg.target, DispatchTarget::NewChannel));
    let t = table.lock().unwrap();
    assert!(t.pending.is_empty(), "弹出即从待派队列消失");
    assert_eq!(t.sources[0].chans.len(), 1, "派发器不建通道");
    assert!(t.sources[0].chans[0].state == ChanState::Busy);
    assert_eq!(t.sources[0].chans[0].spans, vec![(0, 1000)], "派发器不改通道档案");
}

#[test]
fn dispatch_idle_channel_sends_channel_id_only() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    let (mut src, mut rx) = test_source_with_rx("源");
    src.speed = 1.0;
    src.chans.push(test_chan(7, ChanState::Idle));
    t.sources.push(src);
    t.pending.push_back((0, 1000));
    let table = Arc::new(Mutex::new(t));
    dispatch_free(&table, &log);
    let msg = rx.try_recv().expect("应给来源发一条指令");
    assert_eq!(msg.span, (0, 1000));
    match msg.target {
        DispatchTarget::Channel(id) => assert_eq!(id, 7),
        _ => panic!("空闲通道应发 Channel 指令"),
    }
    let t = table.lock().unwrap();
    assert!(t.pending.is_empty());
    assert!(t.sources[0].chans[0].state == ChanState::Idle, "派发器不改通道状态");
    assert!(t.sources[0].chans[0].spans.is_empty());
}

#[test]
fn dispatch_respects_max_k_and_keeps_pending_when_no_candidate() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    let (mut src, mut rx) = test_source_with_rx("源");
    src.speed = 1.0;
    for id in 1..=MAX_K as u64 {
        src.chans.push(ChanStat {
            id,
            state: ChanState::Busy,
            in_flight: 0,
            spans: vec![(0, 1), (1, 2)], // 当前片 + 排队片，不能再塞
        });
    }
    t.sources.push(src);
    t.pending.push_back((0, 1000));
    let table = Arc::new(Mutex::new(t));
    dispatch_free(&table, &log);
    assert!(rx.try_recv().is_err(), "达到 MAX_K 且无空闲通道时不得派发");
    let t = table.lock().unwrap();
    assert_eq!(t.sources[0].chans.len(), MAX_K);
    assert_eq!(t.pending.front(), Some(&(0, 1000)), "无候选时区间留在队列");
}

#[test]
fn requeue_source_restores_channel_and_extra_spans() {
    let mut t = TaskTable::new();
    let mut src = test_source("源");
    src.chans.push(ChanStat {
        id: 1,
        state: ChanState::Busy,
        in_flight: 5,
        spans: vec![(0, 10), (10, 20)],
    });
    src.chans.push(ChanStat {
        id: 2,
        state: ChanState::Dial,
        in_flight: 50,
        spans: vec![(20, 30)],
    });
    t.sources.push(src);
    let n = requeue_source(&mut t, 0, vec![(30, 40)]);
    assert_eq!(n, 4, "通道手上与未处理通知里的区间都要回队");
    assert!(t.sources[0].dying);
    assert!(t.sources[0].chans.is_empty());
    let all: Vec<Span> = t.pending.iter().copied().collect();
    for r in [(0, 10), (10, 20), (20, 30), (30, 40)] {
        assert!(all.contains(&r), "回队应带原起止: {r:?}");
    }
    // 再次收口不会凭空多出区间
    assert_eq!(requeue_source(&mut t, 0, Vec::new()), 0);
    assert_eq!(t.pending.len(), 4);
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
