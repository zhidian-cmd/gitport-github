//! 通道字典（原 MirrorLoad）记账测试：EMA 语义、守卫生命周期、大小文件解耦。
use super::*;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// 段级稳态速度 EMA：首样直入、二次平滑；0/非有限值不写。
#[test]
fn steady_rate_note_ema() {
    let ld = load_of("ect-slot.test");
    ld.steady_rate_bps.store(0, Ordering::Relaxed);
    note_steady("ect-slot.test", 8.0 * 1024.0 * 1024.0);
    assert_eq!(
        ld.steady_rate_bps.load(Ordering::Relaxed),
        8 * 1024 * 1024,
        "首样直入"
    );
    note_steady("ect-slot.test", 4.0 * 1024.0 * 1024.0);
    assert_eq!(
        ld.steady_rate_bps.load(Ordering::Relaxed),
        7 * 1024 * 1024,
        "EMA 8M×3/4 + 4M×1/4 = 7M"
    );
    // 零值与非有限值不覆盖旧值。
    note_steady("ect-slot.test", 0.0);
    note_steady("ect-slot.test", f64::NAN);
    assert_eq!(
        ld.steady_rate_bps.load(Ordering::Relaxed),
        7 * 1024 * 1024,
        "零/NaN 不写，避免假慢"
    );
    ld.steady_rate_bps.store(0, Ordering::Relaxed);
}

/// 爬坡 EMA：首样直入、二次平滑。
#[test]
fn ramp_note_ema() {
    let ld = load_of("https://ramp-ema.test");
    ld.ramp_ms.store(0, Ordering::Relaxed);
    note_ramp(&ld, 800);
    assert_eq!(ld.ramp_ms.load(Ordering::Relaxed), 800, "首样直入");
    note_ramp(&ld, 200);
    assert_eq!(
        ld.ramp_ms.load(Ordering::Relaxed),
        650,
        "EMA 800×3/4 + 200×1/4 = 650"
    );
    ld.ramp_ms.store(0, Ordering::Relaxed);
}

/// ttfb 入账语义：首样直入，之后 EMA α=1/4 平滑；直连键永不入账恒 0。
#[test]
fn ttfb_note_ema_and_direct_free() {
    let m = load_of("https://ema.test");
    note_ttfb("https://ema.test", 800);
    assert_eq!(m.ttfb_ms.load(Ordering::Relaxed), 800, "首样直入");
    note_ttfb("https://ema.test", 200);
    assert_eq!(
        m.ttfb_ms.load(Ordering::Relaxed),
        650,
        "EMA 800×3/4 + 200×1/4 = 650"
    );
    let d = load_of(&direct_load_key("ema.test"));
    assert_eq!(d.ttfb_ms.load(Ordering::Relaxed), 0, "直连腿不入账恒 0");
    m.ttfb_ms.store(0, Ordering::Relaxed);
}

/// 派发加、逐帧归还、Drop 清残余；超额交付封顶不下溢。
#[test]
fn byte_accounting_lifecycle() {
    let ld = load_of("acct.test");
    ld.in_flight_bytes.store(0, Ordering::Relaxed);
    {
        let mut g = ChannelGuard::charge(ld.clone(), 1000, true);
        assert_eq!(ld.in_flight_bytes.load(Ordering::Relaxed), 1000);
        g.on_frame(400);
        assert_eq!(ld.in_flight_bytes.load(Ordering::Relaxed), 600);
        g.on_frame(400);
        assert_eq!(ld.in_flight_bytes.load(Ordering::Relaxed), 200);
    } // drop：残余归还
    assert_eq!(
        ld.in_flight_bytes.load(Ordering::Relaxed),
        0,
        "Drop 必须清残余"
    );
    {
        let mut g = ChannelGuard::charge(ld.clone(), 100, true);
        g.on_frame(500);
        assert_eq!(
            ld.in_flight_bytes.load(Ordering::Relaxed),
            0,
            "交付封顶于记账"
        );
    }
    assert_eq!(ld.in_flight_bytes.load(Ordering::Relaxed), 0);
    {
        let _g = ChannelGuard::charge(ld.clone(), 4096, true);
        assert_eq!(ld.in_flight_bytes.load(Ordering::Relaxed), 4096);
    }
    assert_eq!(ld.in_flight_bytes.load(Ordering::Relaxed), 0);
}

/// 小文件流与大文件机器绝对解耦: 零充值零归还，不进 ECT 时间槽。
#[test]
fn small_stream_never_touches_big_file_state() {
    let ld = load_of("small-decoupled.test");
    ld.in_flight_bytes.store(0, Ordering::Relaxed);
    ld.in_flight_streams.store(0, Ordering::Relaxed);
    ld.steady_rate_bps.store(0, Ordering::Relaxed);
    let mut g = ChannelGuard::charge(ld.clone(), 1024 * 1024, false); // 小文件流
    g.on_frame(1024 * 1024);
    std::thread::sleep(Duration::from_millis(120));
    g.on_frame(64 * 1024); // 再多帧也不得进时间槽
    drop(g);
    assert_eq!(
        ld.in_flight_bytes.load(Ordering::Relaxed),
        0,
        "零充值零归还"
    );
    assert_eq!(
        ld.in_flight_streams.load(Ordering::Relaxed),
        0,
        "流数零接触"
    );
    assert_eq!(
        ld.steady_rate_bps.load(Ordering::Relaxed),
        0,
        "小文件不喂稳态速度, 零历史保持垫底"
    );
}
