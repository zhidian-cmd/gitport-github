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

fn test_robot(label: &str, chans: Vec<ChanStat>, t1_ms: u64, t2_ms: u64) -> RobotState {
    RobotState {
        label: label.to_string(),
        base_url: "https://example.com/file.zip".to_string(),
        done: 0,
        alive: true,
        dying: false,
        t1_ms,
        t2_ms,
        chans,
    }
}

fn test_chan(id: u64, state: ChanState) -> ChanStat {
    ChanStat {
        id,
        state,
        in_flight: 0,
        spans: Vec::new(),
        last_meter: None,
    }
}

fn stream_test_table() -> Arc<Mutex<TaskTable>> {
    let t = TaskTable::new();
    Arc::new(Mutex::new(t))
}

/// 起一个假机器人：按传入的 report 应答 Probe，把收到的 Dispatch 丢进 out。
fn spawn_fake_robot(
    report: RobotReport,
) -> (
    tokio::sync::mpsc::UnboundedSender<RobotMsg>,
    tokio::sync::mpsc::UnboundedReceiver<DispatchMsg>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<RobotMsg>();
    let (dtx, drx) = tokio::sync::mpsc::unbounded_channel::<DispatchMsg>();
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            match msg {
                RobotMsg::Probe(reply) => {
                    let _ = reply.send(report.clone());
                }
                RobotMsg::Dispatch(d) => {
                    let _ = dtx.send(d);
                }
                RobotMsg::CutTail { ack, .. } => {
                    let _ = ack.send(());
                }
                RobotMsg::Retire(ack) => {
                    let _ = ack.send(());
                }
            }
        }
    });
    (tx, drx)
}

fn test_report(label: &str, chans: Vec<ChanReport>, t1_ms: u64, t2_ms: u64) -> RobotReport {
    RobotReport {
        label: label.to_string(),
        alive: true,
        dying: false,
        done: 0,
        t1_ms,
        t2_ms,
        chans,
    }
}

fn test_chan_report(id: u64, state: ChanState, speed: f64, in_flight: u64, spans: Vec<Span>) -> ChanReport {
    ChanReport { id, state, in_flight, spans, speed }
}

#[test]
fn chan_mut_locates_by_id_not_first() {
    let mut r = test_robot("源", vec![test_chan(5, ChanState::Idle), test_chan(6, ChanState::Idle)], 0, 0);
    chan_mut(&mut r, 6).unwrap().state = ChanState::Busy;
    assert!(r.chans[0].state == ChanState::Idle);
    assert!(r.chans[1].state == ChanState::Busy);
}

#[tokio::test]
async fn dispatch_new_channel_sends_message_only() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    // 一条忙碌通道(速度1,in_flight大) → 新建候选 ECT 最小？这里只有一条来源，
    // 忙碌通道 spans.len()==1 会参选，ECT=(1000+100000)/1；新建=1000/1+150。新建赢。
    let report = test_report(
        "源",
        vec![test_chan_report(1, ChanState::Busy, 1.0, 100_000, vec![(0, 1000)])],
        100,
        50,
    );
    let (handle, mut rx) = spawn_fake_robot(report);
    t.pending.push_back((0, 1000));
    let table = Arc::new(Mutex::new(t));
    dispatch_free(&table, &[handle], &log).await;
    tokio::task::yield_now().await;
    let msg = rx.try_recv().expect("应给机器人发一条指令");
    assert_eq!(msg.span, (0, 1000));
    assert!(matches!(msg.target, DispatchTarget::NewChannel));
    assert!(table.lock().unwrap().pending.is_empty(), "弹出即从待派队列消失");
}

#[tokio::test]
async fn dispatch_idle_channel_sends_channel_id_only() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    let report = test_report(
        "源",
        vec![test_chan_report(7, ChanState::Idle, 1.0, 0, vec![])],
        0,
        0,
    );
    let (handle, mut rx) = spawn_fake_robot(report);
    t.pending.push_back((0, 1000));
    let table = Arc::new(Mutex::new(t));
    dispatch_free(&table, &[handle], &log).await;
    tokio::task::yield_now().await;
    let msg = rx.try_recv().expect("应给机器人发一条指令");
    assert_eq!(msg.span, (0, 1000));
    match msg.target {
        DispatchTarget::Channel(id) => assert_eq!(id, 7),
        _ => panic!("空闲通道应发 Channel 指令"),
    }
    assert!(table.lock().unwrap().pending.is_empty());
}

#[tokio::test]
async fn dispatch_keeps_pending_when_no_candidate() {
    let log: crate::util::LogFn = Arc::new(|_| {});
    let mut t = TaskTable::new();
    t.dispatch_era = true;
    // 全部忙碌且队列满(spans.len()==2)，无空闲、达到 MAX_K → 无候选。
    let chans: Vec<ChanReport> = (1..=MAX_K as u64)
        .map(|id| test_chan_report(id, ChanState::Busy, 1.0, 0, vec![(0, 1), (1, 2)]))
        .collect();
    let (handle, mut rx) = spawn_fake_robot(test_report("源", chans, 0, 0));
    t.pending.push_back((0, 1000));
    let table = Arc::new(Mutex::new(t));
    dispatch_free(&table, &[handle], &log).await;
    assert!(rx.try_recv().is_err(), "达到 MAX_K 且无空闲通道时不得派发");
    assert_eq!(table.lock().unwrap().pending.front(), Some(&(0, 1000)), "无候选时区间留在队列");
}

#[test]
fn retire_source_restores_all_spans_and_marks_dying() {
    let mut r = test_robot(
        "源",
        vec![
            ChanStat { id: 1, state: ChanState::Busy, in_flight: 5, spans: vec![(0, 10), (10, 20)], last_meter: None },
            ChanStat { id: 2, state: ChanState::Dial, in_flight: 50, spans: vec![(20, 30)], last_meter: None },
        ],
        0,
        0,
    );
    let spans = retire_source(&mut r);
    assert_eq!(spans.len(), 3, "所有通道手上的区间都要取出");
    assert!(r.dying, "标死");
    assert!(r.chans.is_empty(), "通道清空");
    for x in [(0, 10), (10, 20), (20, 30)] {
        assert!(spans.contains(&x), "回队应带原起止: {x:?}");
    }
    assert!(retire_source(&mut r).is_empty(), "再次收口不会凭空多出区间");
}

#[test]
fn cut_formula_leaves_both_sides_and_uses_fast_pair() {
    // C = (R − Ramp_fast×V_slow) × V_fast / (V_fast + V_slow)
    // R=100MB, V_slow=1MB/s=1000B/ms, V_fast=4MB/s=4000B/ms, Ramp_fast=(T1+T2)/2=500ms
    let r = 100_000_000f64;
    let v_slow = 1000.0f64; // B/ms
    let v_fast = 4000.0f64; // B/ms
    let ramp_fast_ms = (800u64 + 200u64) as f64 / 2.0; // (T1+T2)/2 = 500ms
    let c = (r - ramp_fast_ms * v_slow) * v_fast / (v_fast + v_slow);
    assert!(c > 0.0, "值得切");
    assert!(c < r, "切走的小于剩余");
    // 留下与切走同时跑完：留/R_slow ≈ 切/V_fast + ramp
    let left = r - c;
    let left_ms = left / v_slow;
    let cut_ms = c / v_fast + ramp_fast_ms;
    assert!((left_ms - cut_ms).abs() < 1.0, "两边完成时刻应相等: 留 {left_ms}ms vs 切 {cut_ms}ms");
}

#[test]
fn robot_report_reads_speed_from_last_meter() {
    // last_meter 现算 robust_rate：封板的轴上有样本就能报速度；无轴记 0。
    use crate::server::mitm::download::meter;
    let mut r = test_robot("源", vec![test_chan(1, ChanState::Busy)], 0, 0);
    // 无 meter → 0
    assert_eq!(r.report().chans[0].speed, 0.0);
    let m = meter::open();
    m.record(1000);
    m.record(1000);
    m.seal();
    if let Some(c) = r.chans.get_mut(0) {
        c.last_meter = Some(m);
    }
    assert!(r.report().chans[0].speed > 0.0, "封板轴应能现算速度");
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
