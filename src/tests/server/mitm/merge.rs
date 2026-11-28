use super::*;
use std::time::Duration;

/// 测试段：四元组补成生产五元组（owner 默认 test）。
fn t(s: u64, e: u64, at: Instant, b: BoxBody) -> (u64, u64, Instant, BoxBody, String) {
    (s, e, at, b, "test".to_string())
}

/// 平均切必须零缝覆盖整个区间，相邻段共享边界。
#[test]
fn split_even_covers_without_gap() {
    let segs = split_even(0, 1000, 4);
    assert_eq!(segs, vec![(0, 250), (250, 500), (500, 750), (750, 1000)]);
    for w in segs.windows(2) {
        assert_eq!(w[0].1, w[1].0, "相邻段必须共享边界");
    }
}

/// 除不尽时余数归最后一段，总数不能少一个字节。
#[test]
fn split_even_remainder_goes_to_last() {
    let segs = split_even(0, 1000, 3);
    assert_eq!(segs, vec![(0, 333), (333, 666), (666, 1000)]);
    assert_eq!(segs.iter().map(|(s, e)| e - s).sum::<u64>(), 1000);
}

/// 非零起点：切分围绕客户端请求的区间，不回到 0。
#[test]
fn split_even_keeps_base_offset() {
    let segs = split_even(500, 300, 3);
    assert_eq!(segs, vec![(500, 600), (600, 700), (700, 800)]);
}

/// 段数超过字节数时收缩，不允许出现零长段。
#[test]
fn split_even_shrinks_below_byte_count() {
    let segs = split_even(0, 3, 8);
    assert_eq!(segs.len(), 3);
    assert!(segs.iter().all(|(s, e)| e > s));
    assert_eq!(split_even(0, 0, 4), Vec::new(), "零长区间不切");
}

/// Range 解析：闭区间、开区间、多区间、畸形。
#[test]
fn parse_range_shapes() {
    assert_eq!(parse_range(Some("bytes=0-99")), Some((0, Some(99))));
    assert_eq!(parse_range(Some("bytes=100-")), Some((100, None)));
    // 多区间响应直接不认。
    assert_eq!(parse_range(Some("bytes=0-99,200-299")), None);
    assert_eq!(parse_range(None), None);
    assert_eq!(parse_range(Some("bytes=abc")), None);
    assert_eq!(parse_range(Some("0-99")), None);
}

/// 单字节探片：下载器探路请求，必须从小文件路径走，不进切分。
#[test]
fn probe_range_detection() {
    assert!(is_probe_range(Some("bytes=0-0")));
    assert!(is_probe_range(Some("bytes=1024-1024")));
    assert!(!is_probe_range(Some("bytes=0-99")));
    assert!(!is_probe_range(Some("bytes=0-")));
    assert!(!is_probe_range(None));
}

/// 从 Content-Range 头取文件总长。
#[test]
fn content_range_total_parse() {
    assert_eq!(
        content_range_total(Some("bytes 0-0/2097152000")),
        Some(2097152000)
    );
    assert_eq!(
        content_range_total(Some("bytes 0-524287999/2097152000")),
        Some(2097152000)
    );
    assert_eq!(content_range_total(Some("bytes 0-0/*")), None);
    assert_eq!(content_range_total(None), None);
}

fn seg(data: &'static [u8]) -> BoxBody {
    BoxBody::new(http_body_util::StreamBody::new(futures_util::stream::iter(
        vec![Ok::<_, std::io::Error>(Frame::data(Bytes::from_static(
            data,
        )))],
    )))
}

/// 供 prefix 字节后装死（真停滞，不是 EOF）。
fn stalled(prefix: &'static [u8]) -> BoxBody {
    struct Stalled {
        left: Option<Bytes>,
    }
    impl hyper::body::Body for Stalled {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            let me = self.get_mut();
            match me.left.take() {
                Some(b) => std::task::Poll::Ready(Some(Ok(Frame::data(b)))),
                None => std::task::Poll::Pending,
            }
        }
    }
    BoxBody::new(Stalled {
        left: Some(Bytes::from_static(prefix)),
    })
}

fn poll(
    m: &mut MergeBody,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
    hyper::body::Body::poll_frame(std::pin::Pin::new(m), cx)
}

/// 拉一次，返回是否已经全部交付。
fn drain(m: &mut MergeBody, out: &mut Vec<u8>) -> bool {
    let waker = futures_util::task::noop_waker_ref();
    let mut cx = std::task::Context::from_waker(waker);
    loop {
        match poll(m, &mut cx) {
            std::task::Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    out.extend_from_slice(d);
                }
            }
            std::task::Poll::Ready(Some(Err(e))) => panic!("不应出错: {e}"),
            std::task::Poll::Ready(None) => return m.sent() >= m.total(),
            std::task::Poll::Pending => return false,
        }
    }
}

/// 给段造一个"首帧在 now−1s、稳态速度 got B/s"的样本，供判据测试用。
fn with_rate(m: &mut MergeBody, start: u64, got: u64, now: Instant) {
    let s = m.segs.get_mut(&start).unwrap();
    s.first_at = Some(now - Duration::from_secs(1));
    s.begin = now - Duration::from_secs(1);
    s.got = got;
    s.steady_rate = Some(got as f64);
    s.last_poll = now;
}

/// 顺序泵：段 1 供完接段 2；段 1 早断登记缺口，补发流续到边界再接段 2。
#[test]
fn merge_pumps_and_rescues() {
    let now = Instant::now();
    // 段 1 [0..6) 只供 2B 就 EOF（缺口 [2..6)）；段 2 [6..10) 完整。
    let mut m = MergeBody::new(
        vec![t(0, 6, now, seg(b"AA")), t(6, 10, now, seg(b"BBBB"))],
        10,
    );
    let mut out = Vec::new();
    assert!(!drain(&mut m, &mut out), "缺口在，交付不可能结束");
    assert_eq!(out, b"AA");
    assert_eq!(m.take_fill(), Some((2, 6)), "缺口 [2..6) 排进补发");
    m.feed(2, 6, now, seg(b"CCCC"), "test".into());
    assert!(drain(&mut m, &mut out), "补上后应走完");
    assert_eq!(out, b"AACCCCBBBB");
    assert_eq!(m.sent(), 10);
}

/// 九段必须并发读：队首卡住时后面的段也要被推。
#[test]
fn segments_are_read_concurrently() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct Stuck(Arc<AtomicUsize>);
    impl hyper::body::Body for Stuck {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Pending
        }
    }

    struct Counted {
        left: Option<Bytes>,
        polls: Arc<AtomicUsize>,
    }
    impl hyper::body::Body for Counted {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            let me = self.get_mut();
            me.polls.fetch_add(1, Ordering::SeqCst);
            match me.left.take() {
                Some(b) => std::task::Poll::Ready(Some(Ok(Frame::data(b)))),
                None => std::task::Poll::Ready(None),
            }
        }
    }

    let now = Instant::now();
    let stuck_polls = Arc::new(AtomicUsize::new(0));
    let tail_polls = Arc::new(AtomicUsize::new(0));
    let mut m = MergeBody::new(
        vec![
            t(0, 4, now, BoxBody::new(Stuck(stuck_polls.clone()))),
            t(
                4,
                8,
                now,
                BoxBody::new(Counted {
                    left: Some(Bytes::from_static(b"BBBB")),
                    polls: tail_polls.clone(),
                }),
            ),
        ],
        8,
    );
    let waker = futures_util::task::noop_waker_ref();
    let mut cx = std::task::Context::from_waker(waker);
    let first = poll(&mut m, &mut cx);
    assert!(first.is_pending(), "队首卡住时不可能有交付");
    assert_eq!(m.sent(), 0, "一个字节都不该出去");
    assert!(
        tail_polls.load(Ordering::SeqCst) >= 2,
        "队首卡着的时候，后面那段必须已经被读完（一帧 + EOF），实际只推了 {} 次",
        tail_polls.load(Ordering::SeqCst)
    );
    assert!(stuck_polls.load(Ordering::SeqCst) >= 1, "队首也必须被推过");
}

/// 段边界吻合时直接接下一段，不登记缺口。
#[test]
fn merge_no_gap_when_boundary_aligned() {
    let now = Instant::now();
    let mut m = MergeBody::new(
        vec![t(0, 4, now, seg(b"AAAA")), t(4, 8, now, seg(b"BBBB"))],
        8,
    );
    let mut out = Vec::new();
    assert!(drain(&mut m, &mut out), "不该有缺口");
    assert!(m.fill.is_empty(), "边界吻合不该排补发");
    assert_eq!(out, b"AAAABBBB");
}

/// 交付到 total 即收，多余字节丢弃。
#[test]
fn merge_stops_at_declared_total() {
    let now = Instant::now();
    let mut m = MergeBody::new(vec![t(0, 40, now, seg(&[3u8; 100]))], 40);
    let mut out = Vec::new();
    assert!(drain(&mut m, &mut out));
    assert_eq!(out.len(), 40);
    assert!(out.iter().all(|&b| b == 3));
}

/// 让位：父段缩到新边界即放手，尾巴排给下一条流，多余字节丢弃。
#[test]
fn cut_shrinks_boundary_and_hands_off_tail() {
    let now = Instant::now();
    let mut m = MergeBody::new(vec![t(0, 100, now, seg(&[b'A'; 100]))], 100);
    let cut = m.cut(0, 40).expect("应能切");
    assert_eq!(cut, (40, 100));
    assert_eq!(m.take_fill(), Some((40, 100)));
    let mut out = Vec::new();
    assert!(!drain(&mut m, &mut out), "尾巴还没人接");
    assert_eq!(out.len(), 40, "父流交到新边界就停");
    assert!(out.iter().all(|&b| b == b'A'));
    m.feed(40, 100, now, seg(&[b'C'; 60]), "test".into());
    assert!(drain(&mut m, &mut out));
    assert_eq!(out.len(), 100);
    assert!(out[40..].iter().all(|&b| b == b'C'), "尾部必须来自接手的流");
}

/// 整段让出：cut 到 pos 时把 [pos, end) 全部排补发，父段只剩已收部分。
#[test]
fn cut_to_pos_hands_off_whole_remaining() {
    let now = Instant::now();
    let mut m = MergeBody::new(vec![t(0, 100, now, stalled(b"AAAA"))], 100);
    with_rate(&mut m, 0, 40, now); // pos=40, remaining=60
    let cut = m.cut(0, 40).expect("切到 pos 应允许");
    assert_eq!(cut, (40, 100));
    assert_eq!(m.segs.get(&0).unwrap().end, 40, "父段只剩已收那截");
    assert_eq!(m.take_fill(), Some((40, 100)), "整段剩余全排补发");
}

/// 停滞只收自己没收到的那截，缓冲里的字节一个都不丢。
#[test]
fn reap_keeps_received_bytes() {
    let now = Instant::now();
    let mut m = MergeBody::new(vec![t(0, 10, now, stalled(b"AAAA"))], 10);
    let mut out = Vec::new();
    assert!(!drain(&mut m, &mut out), "供完 4B 就该停住等");
    assert_eq!(out, b"AAAA");
    assert!(!m.reap_stalled(now), "才刚开始，不该收尸");
    assert!(
        m.reap_stalled(now + Duration::from_millis(STALL_MS + 1)),
        "超时该收尸"
    );
    assert_eq!(m.take_fill(), Some((4, 10)), "只补没收到的那截");
    assert!(!drain(&mut m, &mut out));
    assert_eq!(out, b"AAAA");
    m.feed(4, 10, now, seg(b"BBBBBB"), "test".into());
    assert!(drain(&mut m, &mut out));
    assert_eq!(out, b"AAAABBBBBB");
}

/// 段正常收尾置完成标志：驱动循环据此提前体检，取走即清、不会重复触发。
#[test]
fn segment_completion_raises_done_probe() {
    let now = Instant::now();
    // A 先给 2B 再 EOF，B 留在后面：A 不会被缺口分支从 segs 里移除，能查到冻结值。
    let mut m = MergeBody::new(
        vec![t(0, 2, now, seg(b"AA")), t(2, 10, now, stalled(b""))],
        10,
    );
    assert!(!m.take_done_probe(), "没段收尾不该有信号");
    let mut out = Vec::new();
    assert!(!drain(&mut m, &mut out), "第二段没货，交付不会结束");
    assert_eq!(out, b"AA");
    assert!(m.segs.get(&0).unwrap().done, "段已 EOF 收尾");
    assert!(
        m.segs.get(&0).unwrap().steady_rate.is_some(),
        "收尾时定格稳态速度，供基准比较"
    );
    assert!(m.take_done_probe(), "完成事件必须置位");
    assert!(!m.take_done_probe(), "取走即清，避免重复触发");
}

/// 稳态采样：首帧 burst 不进分子，只用 350→500ms 窗内的实收字节算速度。
#[test]
fn steady_rate_uses_only_post_first_frame_window() {
    let now = Instant::now();
    let mut s = Seg::new(0, 1 << 20, now, seg(b""), "test".into());
    // 没首帧时任何采样都不落定。
    assert!(!s.sample_steady(now), "没首帧不落定");
    let first = now - Duration::from_secs(2);
    // 首帧 burst 800KB，随后才慢慢收。
    s.on_first_frame(first);
    s.got = 800 * 1024;
    assert!(
        !s.sample_steady(first + Duration::from_millis(300)),
        "没到 350ms 基线不落定"
    );

    // 350ms 基线：此刻 got 已是首帧+首帧后那 1000B。
    let base = first + Duration::from_millis(350);
    s.got += 1000;
    assert!(!s.sample_steady(base), "基线拍只记快照，不落定");

    // 500ms：窗内又收 1000B（150ms）→ 6666.67B/s。
    let end = first + Duration::from_millis(500);
    s.got += 1000;
    assert!(s.sample_steady(end), "500ms 应落定稳态速度");
    let r = s.steady_rate.unwrap();
    assert!(
        (r - 1000.0 / 0.15).abs() < 100.0,
        "只用窗内 1000B/150ms 算，首帧 burst 不进分子: {r}"
    );
    // 落定后不再变：后续再收多少都不改。
    s.got += 1_000_000;
    assert!(!s.sample_steady(end + Duration::from_secs(1)), "落定后不再采");
    assert_eq!(s.steady_rate.unwrap(), r, "稳态速度一旦落定不再变");
}

/// 提前收尾的路：一趟到齐等不到 500ms 窗，用已知区间长度算全程均速，不从 got 累加、不剔首帧。
#[test]
fn early_finish_freeze_uses_known_range() {
    let now = Instant::now();
    let mut s = Seg::new(0, 1 << 20, now, seg(b""), "test".into());
    let first = now - Duration::from_millis(200);
    s.on_first_frame(first); // 首帧即整段到齐
    s.got = 1 << 20; // 实测字节也到齐，但 freeze 不看 got
    assert!(s.freeze(now, true), "提前收尾应落定速度");
    let r = s.steady_rate.unwrap();
    assert!(
        (r - (1 << 20) as f64 / 0.2).abs() < 100.0,
        "已知区间 1MB/0.2s = 5MB/s；一趟到齐也测得到: {r}",
    );
    assert!(!s.freeze(now, true), "已落定不重复喂");
}

/// 出错/停滞段不落速度样本。
#[test]
fn freeze_skips_failed_segments() {
    let now = Instant::now();
    let mut s = Seg::new(0, 1 << 20, now, seg(b""), "test".into());
    s.on_first_frame(now - Duration::from_millis(200));
    s.got = 1 << 20;
    assert!(!s.freeze(now, false), "出错段不落速度样本");
    assert!(s.steady_rate.is_none(), "出错段不留速度");
}

/// 有进展就清零：补发只要下到字节，就不该算进"连续空手"。
#[test]
fn dead_fill_counter_resets_on_progress() {
    let now = Instant::now();
    let mut m = MergeBody::new(vec![t(0, 4, now, seg(b"AAAA"))], 4);
    for _ in 0..MAX_DEAD_FILLS {
        m.dead_fills += 1;
    }
    assert!(m.exhausted());
    let mut out = Vec::new();
    assert!(drain(&mut m, &mut out));
    assert!(!m.exhausted(), "字节流动起来就该清零");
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

/// 206 起点不符或缺 Content-Range 都不能拼进合并流。
#[test]
fn segment_206_must_match_requested_start() {
    let cr = "bytes 262144-524287/1608296";
    assert!(check_segment_start(Some(cr), 262_144).is_ok());
    assert!(
        check_segment_start(Some(cr), 0).is_err(),
        "第三方镜像回了错段，起点不符必须当段失败"
    );

    assert!(
        check_segment_start(None, 0).is_err(),
        "206 缺 Content-Range 不能收"
    );
}
