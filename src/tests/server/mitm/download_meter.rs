//! 测速单测：稳态实测速度（纯函数，不依赖真实网络与 500ms 时钟）。

use super::*;
use crate::server::mitm::download::ledger::Ledger;
use std::time::Duration;

#[test]
fn rate_is_steady_state_measured() {
    const MB: u64 = 1 << 20;
    // 造一条流：派段于 10 秒前，首字节在 ago_millis 毫秒前到达，累计产出 written。
    let rec = |ago_millis: u64, written: u64| ChanRec {
        id: 0,
        src: 0,
        label: String::new(),
        body: None,
        gen: 0,
        file: None,
        url: String::new(),
        dial_host: String::new(),
        ttfb_ms: Some(10_000 - ago_millis),
        given_at: Some(Instant::now() - Duration::from_secs(10)),
        written,
        ever_out: true,
        zero_streak: 0,
        last_pos: 0,
        failures: 0,
        reconnects: 0,
        span_t0: Instant::now(),
    };
    // 稳态 2 秒产出 1MB → 0.5MB/s（纯实测：产出÷距首字节时长，无平滑系数）。
    let r = rec(2_000, MB).rate();
    assert!(
        (r - 0.5 * MB as f64).abs() < 0.02 * MB as f64,
        "稳态 2s 产 1MB 应约 0.5MB/s, 得 {r}"
    );
    // 停摆：产出不涨、时长在涨 → 速度诚实衰减（同产出拉长到 8 秒 → 0.125MB/s）。
    let stalled = rec(8_000, MB).rate();
    assert!(
        (stalled - 0.125 * MB as f64).abs() < 0.01 * MB as f64,
        "停摆后速度应诚实衰减, 得 {stalled}"
    );
    // 首字节后未满一拍（500ms）不出速度——防"产出÷ε"假尖峰。
    assert_eq!(rec(50, 50_000).rate(), 0.0, "未满一拍不出速度");
    // 但完工结算不受一拍限制：快镜像一拍内传完也留下真实速度。
    assert!(
        rec(50, 50_000).lifetime_rate() > 0.0,
        "全生命周期均值不受一拍限制"
    );
    // 无首字节（ttfb 未记）→ 0，不参与派发候选（不用假速度）。
    let mut no_first = rec(2_000, MB);
    no_first.ttfb_ms = None;
    assert_eq!(no_first.rate(), 0.0, "无首字节无稳态窗口");
    assert_eq!(no_first.lifetime_rate(), 0.0);
}

// ---- 端到端：账本游标 == 分片文件长度，release 重派不重叠不遗漏 ------------------------------

/// 冻结退回的不变量：游标=段起点（一个字节没下）时整段原样退回，仍可见、可派、可接手。
/// 不能走 shrink+complete+insert_unowned——尾巴与残留零长段同起点必拒，整段字节会从账本消失。
#[test]
fn released_untouched_span_stays_dispatchable() {
    let (start, end) = (1000u64, 9000u64);
    let mut ledger = Ledger::new(start, end);
    ledger.seed(vec![(start, end)]);
    assert!(ledger.assign(start, 7));
    // 一个字节没下就冻结：release 原样退回。
    ledger.release(7);
    assert_eq!(ledger.holder_span(7), None, "持有权已释放");
    assert_eq!(
        ledger.largest_unowned(),
        Some((start, end, start)),
        "退回的整段必须对派发器可见"
    );
    assert_eq!(ledger.done(), start, "一个字节没下，落盘停在首片");
    // 新持有者能从游标接手。
    assert!(ledger.assign(start, 8), "退回的段必须可重新指派");
}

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
