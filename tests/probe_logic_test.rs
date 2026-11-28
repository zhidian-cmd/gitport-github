//! 微观物理量算法 v5 的独立验收：纯同步、无 I/O、无 tokio、不存历史包、全原子无锁。
//!
//! 运行：cargo test --test probe_logic_test -- --nocapture

#[path = "../src/server/mitm/download/hub.rs"]
mod probe_logic;

use probe_logic::HubLedger;
use std::time::{Duration, Instant};

const KB64: u64 = 65_536;
/// 浮点比较容差：EMA 是乘加链，逐位相等不可求。
const EPS: f64 = 1e-9;

fn ms(base: Instant, n: u64) -> Instant {
    base + Duration::from_millis(n)
}

/// 场景 A：大文件持续下载。速度从 0 平滑逼近 32768，不许一步到顶。
#[test]
fn scene_a_big_file_ramp() {
    let ch = HubLedger::new();
    let base = Instant::now();

    let r0 = ch.record_frame_at(KB64, ms(base, 0), 0, false);
    println!(
        "[A#1 首包] speed={:.4} frozen={}",
        r0.current_speed, r0.is_frozen
    );
    assert_eq!(r0.current_speed, 0.0, "大文件首包速度必须是 0");

    let r1 = ch.record_frame_at(KB64, ms(base, 2), 0, false);
    println!(
        "[A#2 +2ms] speed={:.4} frozen={}",
        r1.current_speed, r1.is_frozen
    );
    assert!(
        (r1.current_speed - 32768.0 * 0.2).abs() < EPS,
        "第二包必须等于 32768*0.2 = 6553.6，实测 {}",
        r1.current_speed
    );

    let r2 = ch.record_frame_at(KB64, ms(base, 4), 0, false);
    println!(
        "[A#3 +4ms] speed={:.4} frozen={}",
        r2.current_speed, r2.is_frozen
    );
    assert!(
        (r2.current_speed - (6553.6 * 0.8 + 32768.0 * 0.2)).abs() < EPS,
        "第三包必须等于 11796.48，实测 {}",
        r2.current_speed
    );

    // 继续灌，确认单调逼近而不越过 32768。
    let mut prev = r2.current_speed;
    let mut cur = 0.0;
    for i in 4..=12u64 {
        let r = ch.record_frame_at(KB64, ms(base, i * 2), 0, false);
        println!(
            "[A#{i:02} +{}ms] speed={:.4} frozen={}",
            i * 2,
            r.current_speed,
            r.is_frozen
        );
        assert!(r.current_speed > prev, "每包都必须向 32768 逼近");
        assert!(r.current_speed < 32768.0, "不许越过物理上限 32768");
        prev = r.current_speed;
        cur = r.current_speed;
    }
    println!("[A-结论] 12 包后 speed={:.4}，理论上限 32768", cur);
    assert_eq!(ch.total_bytes(), KB64 * 12, "累计字节必须对齐");
}

/// 场景 B：极速小文件。首包即尾包，速度 = 字节 / 爬坡。
#[test]
fn scene_b_small_file_single_frame() {
    let ch = HubLedger::new();
    let base = Instant::now();
    let r = ch.record_frame_at(1500, ms(base, 0), 150, true);
    println!(
        "[B 首包即尾包] size=1500 ramp=150ms → speed={:.4} frozen={}",
        r.current_speed, r.is_frozen
    );
    assert!(
        (r.current_speed - 10.0).abs() < EPS,
        "必须等于 1500/150 = 10.0，实测 {}",
        r.current_speed
    );
    assert!(!r.is_frozen);
    assert_eq!(ch.total_bytes(), 1500);
}

/// 场景 D：亚毫秒精度。1.8ms 的间隔不能被截断成 1ms。
#[test]
fn scene_d_sub_ms_precision() {
    let ch = HubLedger::new();
    let base = Instant::now();
    let r0 = ch.record_frame_at(KB64, base, 0, false);
    assert_eq!(r0.current_speed, 0.0);

    let r = ch.record_frame_at(KB64, base + Duration::from_micros(1_800), 0, false);
    let instant_true = KB64 as f64 / 1.8;
    let expect = instant_true * 0.2;
    println!(
        "[D] gap=1.8ms → 瞬时={:.4} speed={:.4}（若截断成 1ms 会得 {:.4}）",
        instant_true,
        r.current_speed,
        (KB64 as f64 / 1.0) * 0.2
    );
    assert!(
        (r.current_speed - expect).abs() < 1e-6,
        "1.8ms 必须按 1.8 算，期望 {expect}，实测 {}",
        r.current_speed
    );
}

/// 场景 C：大停顿报警。两次 800ms 停顿，第一次计数、第二次报警。
#[test]
fn scene_c_stall_alarm() {
    let ch = HubLedger::new();
    let base = Instant::now();

    let mut flags = Vec::new();
    for i in 0..3u64 {
        let t = i * 2;
        let r = ch.record_frame_at(KB64, ms(base, t), 0, false);
        println!(
            "[C-正常#{i}] t={t}ms speed={:.2} frozen={}",
            r.current_speed, r.is_frozen
        );
        flags.push(r.is_frozen);
    }
    assert!(
        flags.iter().all(|f| !*f),
        "正常节奏三次都不得报警：{flags:?}"
    );

    let r1 = ch.record_frame_at(0, ms(base, 6 + 800), 0, false);
    println!(
        "[C-停顿#1] t=806ms speed={:.2} frozen={}",
        r1.current_speed, r1.is_frozen
    );
    assert!(!r1.is_frozen, "第一次停顿只计数，不得报警");

    let r2 = ch.record_frame_at(0, ms(base, 6 + 1600), 0, false);
    println!(
        "[C-停顿#2] t=1606ms speed={:.2} frozen={}",
        r2.current_speed, r2.is_frozen
    );
    assert!(r2.is_frozen, "第二次连续停顿必须报警");

    println!(
        "[C-结论] 正常={flags:?} 停顿1={} 停顿2={}",
        r1.is_frozen, r2.is_frozen
    );
}

/// 场景 E：500ms 结算方差（振荡率）。稳通道惩罚=1；单样本信任门槛=1；突降被惩罚且封顶 4。
#[test]
fn scene_e_settle_variance_and_penalty() {
    let ch = HubLedger::new();
    assert_eq!(ch.penalty(), 1.0, "零样本：无惩罚");

    ch.settle_sample(100.0);
    assert_eq!(ch.penalty(), 1.0, "单样本（第一窗）信任门槛：无惩罚");

    ch.settle_sample(100.0);
    assert!(
        (ch.penalty() - 1.0).abs() < EPS,
        "稳通道两窗同速 → 方差 0，惩罚=1"
    );

    // 突降：100 → 10。d=-90，μ=82，σ=34.9，CV=0.425 → 惩罚≈1.64。
    ch.settle_sample(10.0);
    let p = ch.penalty();
    println!("[E] 突降后 penalty={p:.3}");
    assert!(p > 1.0, "突降必须被惩罚");
    assert!(p <= 4.0, "惩罚封顶 4，实测 {p}");
    assert!((p - (1.0 + 1.5 * ((1215.0f64.sqrt()) / 82.0))).abs() < 1e-9, "递推数值对表: {p}");

    // 好样本指数洗方差：连续同速把 CV 压回去（β=0.15 的衰减半径约 60 窗）。
    for _ in 0..60 {
        ch.settle_sample(10.0);
    }
    let p2 = ch.penalty();
    println!("[E] 60 窗同速后 penalty={p2:.3}");
    assert!(p2 < p, "好样本把惩罚压下来: {p} → {p2}");
    assert!(p2 < 1.1, "方差按指数衰减洗回信任区: {p2}");

    // 生产路径冒烟：实时钟喂帧 → settle() 从实时速度取样（池每 500ms 调的就是它）。
    let live = HubLedger::new();
    live.record_frame(KB64);
    live.record_frame(KB64);
    assert!(live.settle(), "有速度就能落样本");
    assert_eq!(live.penalty(), 1.0, "首样本信任门槛");

    // 场景 F：burst 后装死（体流 1s 没帧，池调 settle_stalled_if_due(true) 样本记 0）。
    // 高速样本立住的均值被 0 样本砸出断崖方差，惩罚顶格——公式一"QoS 真抽风"用例。
    let ghost = HubLedger::new();
    for _ in 0..4 {
        ghost.settle_sample(100.0);
    }
    assert!((ghost.penalty() - 1.0).abs() < EPS, "burst 期稳如老狗");
    assert!(ghost.settle_stalled_if_due(true), "首调必到期");
    assert!(!ghost.settle_stalled_if_due(true), "500ms 节奏内不重复采样");
    let pf = ghost.penalty();
    println!("[F] 装死一窗后 penalty={pf:.3}");
    assert!(pf > 1.5, "断崖方差必须现形: {pf}");
    assert!(pf <= 4.0, "惩罚封顶 4");
    // 恢复后好样本把惩罚洗回去。
    for _ in 0..60 {
        ghost.settle_sample(100.0);
    }
    let pr = ghost.penalty();
    println!("[F] 恢复 60 窗后 penalty={pr:.3}");
    assert!(pr < pf && pr < 1.2, "装死记忆指数衰减: {pr}");
}
