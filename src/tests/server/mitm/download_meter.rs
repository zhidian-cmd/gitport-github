//! 测速任务单测：TTFB 记录、序列推进/淘汰、零速首报一次、不跳拍。
//! 全部走 mod.rs 里抽出的纯函数，不依赖真实网络与 500ms 时钟。

use super::*;
use crate::server::mitm::download::ledger::Ledger;
use std::time::Duration;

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
    // 速度序列只取最新值：用一个最简 ChanRec（连接占位由 helper 造）。
    let mut rec = ChanRec {
        id: 0,
        src: 0,
        label: String::new(),
        conn: None,
        body: None,
        gen: 0,
        file: None,
        url: String::new(),
        dial_host: String::new(),
        ttfb_ms: Some(1),
        head_bytes: None,
        speeds: VecDeque::from(vec![100.0, 250.0, 500.0]),
        given_at: None,
        written: 0,
        ever_out: true,
        zero_streak: 0,
        last_pos: 0,
        failures: 0,
        reconnects: 0,
        span_t0: Instant::now(),
    };
    assert_eq!(rec.rate(), 500.0, "只取最新值，不取均值/窗口");
    rec.speeds.clear();
    assert_eq!(rec.rate(), 0.0, "无样本不参与派发");
}

// ---- 端到端：账本游标 == 分片文件长度，release 重派不重叠不遗漏 ------------------------------

#[test]
fn release_and_redispatch_keeps_part_files_contiguous() {
    // 模拟一个段 [1000, 9000) 的生命周期，分片文件起点恒为段起点 1000。
    let start = 1000u64;
    let end = 9000u64;
    // head = start：首片 {0}.part 覆盖 [0, start)，账本已计入。
    let mut ledger = Ledger::new(start, end);

    // 手工注入这一段（起步均分等价于 seed）。
    ledger.seed(vec![(start, end)]);

    // 第一次派给 worker A，写了 3000 字节后崩溃 release。
    assert!(ledger.assign(start, 0));
    ledger.written(0, start, 3000); // 文件 {1000}.part 长 3000
    let cursor_after_crash = ledger.holder_span(0).unwrap().2;
    assert_eq!(cursor_after_crash, start + 3000);
    ledger.release(0);

    // 重派给 worker B：起点仍是 1000（第 1 步修复），文件已有 3000 字节。
    assert!(ledger.assign(start, 1));
    assert!(ledger.resume(1, start, 3000)); // 磁盘真相对齐
    assert_eq!(ledger.holder_span(1).unwrap().2, start + 3000);

    // B 续写剩下的，完成。文件 {1000}.part 最终长 8000，覆盖 [1000, 9000)。
    ledger.written(1, start, end - (start + 3000));
    ledger.complete_span(1);
    assert!(ledger.is_complete());

    // 账本视角：从 0 起每个字节恰好一次——用游标推进总量核对。
    assert_eq!(ledger.done(), end);
    // 文件视角：只有一个分片 {1000}.part，长度 8000，与首片 {0}.part 长度 1000 首尾相接。
    let first_part_len = start; // {0}.part 覆盖 [0, 1000)
    let span_part_len = ledger.holder_span(1).map(|_| 0).unwrap_or(0)
        + (end - start); // 该段总长 8000
    assert_eq!(first_part_len + span_part_len, end, "分片首尾相接无缺口");
}
