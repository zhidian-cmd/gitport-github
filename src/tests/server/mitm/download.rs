//! download 门判定 + 分档表的纯逻辑测试（阶段①，不碰网络）。
use super::*;

#[test]
fn gate_accepts_only_four_classes() {
    // release：大文件域 + /releases/download 路径
    assert!(is_download_class("github.com", "/o/r/releases/download/v1/a.zip"));
    assert!(is_download_class(
        "github.com",
        "/o/r/releases/latest/download/a.exe"
    ));
    // codeload
    assert!(is_download_class("codeload.github.com", "/o/r/zip/refs/heads/main"));
    // 图片 / 视频媒体 CDN
    assert!(is_download_class(
        "user-images.githubusercontent.com",
        "/x.png"
    ));
    assert!(is_download_class(
        "media.githubusercontent.com",
        "/v.mp4"
    ));
    // 已知小文件：头像 / raw / gist / 资产 / 普通域不进门
    assert!(!is_download_class(
        "avatars.githubusercontent.com",
        "/u/1"
    ));
    assert!(!is_download_class("raw.githubusercontent.com", "/o/r/main/a.rs"));
    assert!(!is_download_class(
        "gist.githubusercontent.com",
        "/x/raw/f"
    ));
    assert!(!is_download_class("github.com", "/o/r"));
    assert!(!is_download_class("api.github.com", "/repos/o/r"));
    // 大小写不敏感
    assert!(is_download_class("CODELOAD.GITHUB.COM", "/o/r/zip/master"));
}

#[test]
fn gate_admits_only_get_for_download_classes() {
    let path = "/o/r/releases/download/v1/a.zip";
    assert!(admissible(&http::Method::GET, "github.com", path));
    assert!(!admissible(&http::Method::HEAD, "github.com", path));
    assert!(!admissible(&http::Method::GET, "github.com", "/o/r"));
}

#[test]
fn source_of_distinguishes_browser_from_downloader() {
    fn req(headers: &[(&str, &str)]) -> http::Request<()> {
        let mut b = http::Request::builder().uri("https://github.com/a.zip");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap()
    }
    assert_eq!(
        source_of(&req(&[("sec-fetch-dest", "video"), ("range", "bytes=0-99")])),
        Source::InternalProxy
    );
    assert_eq!(
        source_of(&req(&[("user-agent", "curl/8.0"), ("range", "bytes=0-99")])),
        Source::ExternalDownloader
    );
    assert_eq!(
        source_of(&req(&[("range", "bytes=0-99")])),
        Source::ExternalDownloader
    );
}

#[test]
fn scheduler_implements_nm_rules() {
    let seg = |s, e| (s, e);
    // m>n：取字节最大的前 n 片整片派出，其余握持。
    let held = vec![seg(0, 100), seg(100, 400), seg(400, 500), seg(500, 650)];
    assert_eq!(schedule(held, 2), vec![seg(100, 400), seg(500, 650)]);
    // m==n：一一对应（按大小排序派出）。
    let held = vec![seg(0, 100), seg(100, 300)];
    assert_eq!(schedule(held, 2), vec![seg(100, 300), seg(0, 100)]);
    // m<n：从最大片按 avg 切；剩余不足 avg 留作一片。
    // 与方案示例一致（800/400，avg=600）→ 切成 600/200/400 共 3 片给 3 条通道。
    let held = vec![seg(0, 800), seg(800, 1200)];
    let out = schedule(held, 4);
    assert_eq!(out, vec![seg(0, 600), seg(600, 800), seg(800, 1200)]);
    assert!(out.windows(2).all(|w| w[0].1 <= w[1].0));
    // 带 Range 只有 1 片：n>1 也切不出，整片派，不预切成碎段。
    assert_eq!(
        schedule(vec![seg(0, 23 * 1024)], 4),
        vec![seg(0, 23 * 1024)]
    );
    // n=0 / 空握持：不出片。
    assert!(schedule(vec![seg(0, 100)], 0).is_empty());
    assert!(schedule(vec![], 3).is_empty());
}

#[test]
fn release_download_path_shape_not_too_loose() {
    assert!(is_download_class(
        "github.com",
        "/cli/cli/releases/download/v2.0.0/gh.zip"
    ));
    assert!(!is_download_class("github.com", "/o/r/releases"));
    assert!(!is_download_class("github.com", "/o/r/releases/tag/v1"));
    assert!(!is_download_class("api.github.com", "/repos/o/r/releases/assets/1"));
}

#[test]
fn size_tiers_match_spec() {
    const K: u64 = 1024;
    const M: u64 = 1024 * K;
    // 边界值逐档验证（含用户指定的 516K，不改成 512K）
    assert_eq!(segments_for(128 * K), 1, "≤128K 单流");
    assert_eq!(segments_for(128 * K + 1), 2, "128K+ 两片");
    assert_eq!(segments_for(256 * K), 2, "≤256K 两片");
    assert_eq!(segments_for(256 * K + 1), 3, "256K+ 三片");
    assert_eq!(segments_for(516 * K), 3, "≤516K 三片");
    assert_eq!(segments_for(516 * K + 1), 4, "516K+ 四片");
    assert_eq!(segments_for(1 * M), 4, "≤1M 四片");
    assert_eq!(segments_for(1 * M + 1), 8, "1M+ 八片");
    assert_eq!(segments_for(2 * M), 8, "≤2M 八片");
    assert_eq!(segments_for(2 * M + 1), 16, "2M+ 十六片");
    assert_eq!(segments_for(4 * M - 1), 16, "<4M 十六片");
    assert_eq!(segments_for(4 * M), 32, "≥4M 三十二片交派发器");
    assert_eq!(segments_for(100 * M), 32, "大文件仍 32 片");
    assert_eq!(segments_for(0), 1, "空/极小单流");
}

#[test]
fn ect_threshold_is_four_mb() {
    assert_eq!(ECT_THRESHOLD, 4 * 1024 * 1024);
}


#[test]
fn probe_parses_content_range_then_content_length() {
    assert_eq!(
        parse_total(Some("bytes 0-9/8192"), Some("10")),
        Probe::Total(8192),
        "优先 Content-Range /total"
    );
    assert_eq!(
        parse_total(None, Some("4096")),
        Probe::Total(4096),
        "无 Content-Range 退回 Content-Length"
    );
    assert_eq!(parse_total(None, None), Probe::Unknown);
    assert_eq!(parse_total(None, Some("0")), Probe::Unknown, "0 长度视为未知");
    assert_eq!(parse_total(None, Some("bad")), Probe::Unknown);
}

#[test]
fn plan_small_is_seamless_and_obeys_tiers() {
    const K: u64 = 1024;
    const M: u64 = 1024 * K;
    // 单流：≤128K 不切
    assert!(plan_small(128 * K).is_empty(), "≤128K 单流不切片");
    // 128K+ 两片，零缝、覆盖到尾
    let segs = plan_small(200 * K);
    assert_eq!(segs.len(), 2);
    assert_eq!(segs[0].0, 0);
    assert_eq!(segs.last().unwrap().1, 200 * K);
    for w in segs.windows(2) {
        assert_eq!(w[0].1, w[1].0, "段间零缝");
    }
    // 2M+ 十六片；≥4M 交派发器（不在池内）
    assert_eq!(plan_small(3 * M).len(), 16);
    assert!(plan_small(4 * M).is_empty(), "≥4M 不进池闭环");
    assert!(plan_small(100 * M).is_empty());
}

#[test]
fn detector_distinguishes_done_from_frozen() {
    use super::super::mirror::MirrorLoad;
    use std::sync::atomic::Ordering;
    let load = MirrorLoad::default();
    // 流数归零 = 片下完，通道转闲：不是冻结。
    assert!(!detector_active(&load));
    assert!(!detector_frozen(&load, 100, 100));
    load.in_flight_streams.store(1, Ordering::Relaxed);
    assert!(detector_active(&load));
    // 有流但字节不动才叫冻结。
    assert!(detector_frozen(&load, 100, 100));
    assert!(!detector_frozen(&load, 100, 90));
}

#[test]
fn timer_scores_ect_and_quick_done() {
    use super::super::mirror::MirrorLoad;
    use std::sync::atomic::Ordering;
    let load = MirrorLoad::default();
    assert!(
        ect_score(&load, 1000) >= u64::MAX / 2,
        "无速度历史垫底"
    );
    load.steady_rate_bps.store(2_000_000, Ordering::Relaxed);
    load.in_flight_streams.store(1, Ordering::Relaxed);
    let fast = ect_score(&load, 1000);
    load.steady_rate_bps.store(200_000, Ordering::Relaxed);
    let slow = ect_score(&load, 1000);
    assert!(fast < slow, "稳态快的通道 ECT 更小");
    assert_eq!(quick_done_bps(1000, 10), 100_000);
}

#[test]
fn cutter_preempts_no_first_frame_and_stalled() {
    use super::cutter::{decide, Policy, Reason};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let view = |pos, first_at, stalled| CutView {
        start: 0,
        pos,
        end: 4_000_000,
        begin: now - Duration::from_secs(3),
        first_at,
        rate: None,
        stalled,
        done: false,
        cut: false,
    };
    // 派出 3s 还没首帧 → 整段让出。
    let got = decide(&view(0, None, None), 8_000_000.0, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Preempt);
    assert_eq!(got.at, 0);
    // 有首帧但字节停滞 2s → 同样抢占。
    let got = decide(
        &view(1_000, Some(now - Duration::from_secs(2)), Some(Duration::from_secs(2))),
        8_000_000.0,
        now,
        &Policy::default(),
    )
    .unwrap();
    assert_eq!(got.reason, Reason::Preempt);
    assert_eq!(got.at, 1_000);
    // 才停 1s：宽限期内不动刀。
    assert!(decide(
        &view(1_000, Some(now - Duration::from_secs(2)), Some(Duration::from_secs(1))),
        8_000_000.0,
        now,
        &Policy::default(),
    )
    .is_none());
}

#[test]
fn cutter_sheds_slow_tail_but_spares_fast() {
    use super::cutter::{decide, Policy, Reason};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let slow = CutView {
        start: 0,
        pos: 1_000_000,
        end: 5_000_000,
        begin: now - Duration::from_secs(4),
        first_at: Some(now - Duration::from_secs(3)),
        rate: Some(1_000_000.0), // 最优的 1/8
        stalled: None,
        done: false,
        cut: false,
    };
    let got = decide(&slow, 8_000_000.0, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Shed);
    assert_eq!(got.at, slow.pos, "shed 从当前进度切，已缓冲字节不重下");
    // 最快段/已完成段不动刀。
    let mut fast = slow;
    fast.rate = Some(8_000_000.0);
    assert!(decide(&fast, 8_000_000.0, now, &Policy::default()).is_none());
    fast.done = true;
    fast.rate = Some(1_000_000.0);
    assert!(decide(&fast, 8_000_000.0, now, &Policy::default()).is_none());
}

#[test]
fn cutter_halves_large_slow_segment_with_floor() {
    use super::cutter::{decide, Policy, Reason};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let mk = |remaining: u64| CutView {
        start: 0,
        pos: 500,
        end: 500 + remaining,
        begin: now - Duration::from_secs(4),
        first_at: Some(now - Duration::from_secs(3)),
        rate: Some(3_000_000.0), // 慢于最优但 4×仍高于最优 → 不到 shed
        stalled: None,
        done: false,
        cut: false,
    };
    let got = decide(&mk(2_000_000), 8_000_000.0, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Halve);
    assert_eq!(got.at, 500 + 1_000_000, "尾半交快通道");
    // 小于 2×min_split：不切碎。
    assert!(decide(&mk(20_000), 8_000_000.0, now, &Policy::default()).is_none());
}

#[test]
fn pool_closed_boundary() {
    const K: u64 = 1024;
    const M: u64 = 1024 * K;
    assert!(!is_pool_closed(128 * K), "≤128K 单流");
    assert!(is_pool_closed(129 * K), "128K+ 池内切");
    assert!(is_pool_closed(4 * M - 1), "<4M 池内");
    assert!(!is_pool_closed(4 * M), "≥4M 交派发器");
}
