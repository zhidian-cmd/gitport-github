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

/// 测试段：四元组补成生产五元组（owner 默认 test）。
fn t(s: u64, e: u64, at: Instant, b: BoxBody) -> (u64, u64, Instant, BoxBody, String) {
    (s, e, at, b, "test".to_string())
}

// ---- 补发驱动：缺口自己续、失败只算空手、绝不提前收尾 ----

/// 假镜像：要 [from, to) 就给 to−from 个同一字节。
fn fake_fetch(byte: u8) -> Fetch {
    Arc::new(move |from: u64, to: u64| {
        Box::pin(async move {
            let n = (to - from) as usize;
            let body: BoxBody = BoxBody::new(http_body_util::StreamBody::new(
                futures_util::stream::iter(vec![Ok::<_, std::io::Error>(
                    hyper::body::Frame::data(Bytes::from(vec![byte; n])),
                )]),
            ));
            Ok(FilledSeg {
                body,
                owner: "fake".to_string(),
            })
        })
    })
}

fn body_of(data: &'static [u8]) -> BoxBody {
    BoxBody::new(http_body_util::StreamBody::new(futures_util::stream::iter(
        vec![Ok::<_, std::io::Error>(Frame::data(
            Bytes::from_static(data),
        ))],
    )))
}

fn ctx_with(fetch: Fetch) -> SplitCtx {
    SplitCtx {
        fetch,
        host: "split.test".into(),
        log: Arc::new(|_: &str| {}),
    }
}

/// 队首段早断：驱动自己起新流补上，整条河走完，绝不提前 EOF。
#[tokio::test]
async fn driver_rescues_early_eof_and_finishes() {
    let now = Instant::now();
    // 段 1 [0,10) 只给 4B 就 EOF；段 2 [10,20) 完整。
    let mb = MergeBody::new(
        vec![
            t(0, 10, now, body_of(b"AAAA")),
            t(10, 20, now, body_of(b"BBBBBBBBBB")),
        ],
        20,
    );
    let body = drive_split(mb, ctx_with(fake_fetch(b'C')));
    let got = http_body_util::BodyExt::collect(body)
        .await
        .expect("不该报错")
        .to_bytes();
    assert_eq!(got.len(), 20, "缺口必须被补上，不能提前结束");
    assert_eq!(&got[..4], b"AAAA");
    assert_eq!(&got[4..10], b"CCCCCC", "缺口 [4,10) 由补发流续上");
    assert_eq!(&got[10..], b"BBBBBBBBBB");
}

/// 补发一直起不来：连续空手若干次后报错，而不是无声无息地少传。
#[tokio::test]
async fn driver_gives_up_after_repeated_dead_fills() {
    let now = Instant::now();
    let dead = body_of(b"");
    let mb = MergeBody::new(vec![t(0, 10, now, dead)], 10);
    let fetch: Fetch = Arc::new(|_, _| Box::pin(async { Err("起流失败".to_string()) }));
    let res = http_body_util::BodyExt::collect(drive_split(mb, ctx_with(fetch))).await;
    assert!(res.is_err(), "补不起来必须报错，不能假装下完");
}

/// 供 prefix 字节后永久 Pending（不注册 waker）：模拟静默装死的上游。
fn silent_body(prefix: &'static [u8]) -> BoxBody {
    struct Silent {
        left: Option<Bytes>,
    }
    impl hyper::body::Body for Silent {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            let me = self.get_mut();
            match me.left.take() {
                Some(b) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(b)))),
                None => std::task::Poll::Pending,
            }
        }
    }
    BoxBody::new(Silent {
        left: Some(Bytes::from_static(prefix)),
    })
}

/// 静默装死上游不许永久挂死，须停滞收尸、补发后错误上抛。
#[tokio::test]
async fn driver_silent_upstream_wakes_and_errors() {
    let now = Instant::now();
    let mb = MergeBody::new(vec![t(0, 10, now, silent_body(b"abc"))], 10);
    let fetch: Fetch = Arc::new(|_, _| Box::pin(async { Err("起流失败".to_string()) }));
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        http_body_util::BodyExt::collect(drive_split(mb, ctx_with(fetch))),
    )
    .await;
    let collected = res.expect("静默停滞不许永久挂死: collect 必须限时收场");
    assert!(collected.is_err(), "补发连续空手必须错误上抛, 而非无声挂起");
}

