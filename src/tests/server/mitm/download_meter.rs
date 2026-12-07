//! 测速任务单测：TTFB 记录、序列推进/淘汰、零速首报一次、不跳拍。
//! 全部走 mod.rs 里抽出的纯函数，不依赖真实网络与 500ms 时钟。

use super::*;

#[test]
fn ttfb_recorded_on_first_output_only() {
    let given = Instant::now();
    let now = given + Duration::from_millis(320);
    // 首批无产出：不记。
    let (t, first) = first_byte_ttfb(None, 0, Some(given), now);
    assert_eq!(t, None);
    assert!(!first);
    // 首次见到产出：记 TTFB = 320ms。
    let (t, first) = first_byte_ttfb(None, 4096, Some(given), now);
    assert_eq!(t, Some(320));
    assert!(first);
    // 已记过：不再覆盖（首字节只记一次）。
    let (t2, first2) = first_byte_ttfb(t, 8192, Some(given), now + Duration::from_secs(1));
    assert_eq!(t2, Some(320));
    assert!(!first2);
    // 没有给出时刻：记不了。
    let (t3, first3) = first_byte_ttfb(None, 4096, None, now);
    assert_eq!(t3, None);
    assert!(!first3);
}

#[test]
fn speed_smoothing_starts_on_first_byte_beat() {
    // 首字节那一拍：序列空 → prev 0，inst = 2×delta，smooth = 0.6×0 + 0.4×inst。
    let empty = VecDeque::new();
    let (s0, stall0, streak0) = sample_speed(&empty, 1000, false, 0);
    assert!((s0 - 800.0).abs() < 1e-6, "首拍 smooth={s0}");
    assert!(!stall0);
    assert_eq!(streak0, 0);

    // 第二拍 delta=2000：inst=4000，prev=800 → smooth=0.6×800+0.4×4000=2080。
    let mut seq = VecDeque::new();
    seq.push_back(800.0);
    let (s1, _, _) = sample_speed(&seq, 2000, true, 0);
    assert!((s1 - 2080.0).abs() < 1e-6, "次拍 smooth={s1}");
}

#[test]
fn stall_notified_once_then_cleared_on_output() {
    // 本期已有产出 + 连续零速：第一拍通知，第二拍不重复。
    let seq = VecDeque::from(vec![100.0]);
    let (_, stall1, streak1) = sample_speed(&seq, 0, true, 0);
    assert!(stall1);
    assert_eq!(streak1, 1);
    let (_, stall2, streak2) = sample_speed(&seq, 0, true, 1);
    assert!(!stall2, "只通知一次");
    assert_eq!(streak2, 2);

    // 首字节等待期（本期无产出）零速不通知。
    let (_, stall3, streak3) = sample_speed(&seq, 0, false, 0);
    assert!(!stall3, "等待期不触发 Stall");
    assert_eq!(streak3, 0);

    // 恢复产出：零速计数清零，速度序列继续。
    let (_, stall4, streak4) = sample_speed(&seq, 500, true, 2);
    assert!(!stall4);
    assert_eq!(streak4, 0);
}

#[test]
fn speed_series_caps_at_sixteen_newest() {
    // 序列超过 16 淘汰最旧：外部取最新值仍正确。
    let mut seq: VecDeque<f64> = (0..SPEED_SERIES_LEN).map(|i| i as f64).collect();
    for n in 16..20u64 {
        let (s, _, _) = sample_speed(&seq, n, true, 0);
        seq.push_back(s);
        while seq.len() > SPEED_SERIES_LEN {
            seq.pop_front();
        }
    }
    assert_eq!(seq.len(), SPEED_SERIES_LEN);
    // 初始 0..16，push 4 次后最旧的 0、1、2、3 被淘汰。
    assert_eq!(seq.front(), Some(&4.0), "最旧的 4 个已淘汰");
    assert!(*seq.back().unwrap() > 0.0, "最新值在尾");
}

#[test]
fn rate_reads_series_newest_only() {
    // 构造一条只有序列的记录（其余字段占位），验证 rate() = 序列最新值。
    let (tx, _rx) = mpsc::channel::<Cmd>(1);
    let rec = ChanRec {
        id: 0,
        src: 0,
        label: String::new(),
        busy: true,
        ttfb_ms: Some(1),
        head_bytes: None,
        speeds: VecDeque::from(vec![100.0, 250.0, 500.0]),
        produced: Arc::new(AtomicU64::new(0)),
        given_at: None,
        cmd_tx: tx,
        handle: None,
        written: 0,
        ever_out: true,
        zero_streak: 0,
        killed: Arc::new(AtomicBool::new(false)),
        grace_ms: Arc::new(AtomicU64::new(2000)),
        meter_gen: 0,
        meter_handle: None,
    };
    assert_eq!(rec.rate(), 500.0, "只取最新值，不取均值/窗口");
}
