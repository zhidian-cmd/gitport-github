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
    // m<n：avg=总字节÷通道数 二次切分，保证每个通道一片（800KB 一片、4 通道 → 4×200KB）。
    let out = schedule(vec![seg(0, 800_000)], 4);
    assert_eq!(
        out,
        vec![seg(0, 200_000), seg(200_000, 400_000), seg(400_000, 600_000), seg(600_000, 800_000)]
    );
    // 多片也照切（总 1.2MB、n=4、avg=300K）：零缝全覆盖，可以多于 n 片（余片回握持队列）。
    let out = schedule(vec![seg(0, 800_000), seg(800_000, 1_200_000)], 4);
    assert_eq!(
        out,
        vec![
            seg(0, 300_000),
            seg(300_000, 600_000),
            seg(600_000, 800_000),
            seg(800_000, 1_100_000),
            seg(1_100_000, 1_200_000)
        ]
    );
    for w in out.windows(2) {
        assert_eq!(w[0].1, w[1].0, "二次切分零缝");
    }
    assert_eq!(out.first().unwrap().0, 0);
    assert_eq!(out.last().unwrap().1, 1_200_000, "二次切分全覆盖，不丢字节");
    // 小片照切（23KB、4 通道 → 4×5888），无任何门槛；total<n 时 avg 兜 1 不出零长片。
    let out = schedule(vec![seg(0, 23 * 1024)], 4);
    assert_eq!(
        out,
        vec![seg(0, 5888), seg(5888, 11776), seg(11776, 17664), seg(17664, 23552)]
    );
    assert_eq!(schedule(vec![seg(0, 2)], 3), vec![seg(0, 1), seg(1, 2)]);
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
fn detector_marks_channel_active_by_streams() {
    use super::pool::ChannelState;
    use std::sync::atomic::Ordering;
    let load = ChannelState::default();
    // 流数归零 = 片下完，通道转闲，可派新片。
    assert!(!detector_active(&load));
    load.in_flight_streams.store(1, Ordering::Relaxed);
    assert!(detector_active(&load));
}

#[test]
fn timer_scores_ect_and_quick_done() {
    use super::pool::ChannelState;
    use std::sync::atomic::Ordering;
    let load = ChannelState::default();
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
        owner: "test".to_string(),
        pen: 1.0,
    };
    // 派出 3s 还没首帧 → 整段让出。
    let got = decide(&view(0, None, None), 8_000_000.0, 0, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Preempt);
    assert_eq!(got.at, 0);
    // 有首帧但字节停滞 2s → 同样抢占。
    let got = decide(
        &view(1_000, Some(now - Duration::from_secs(2)), Some(Duration::from_secs(2))),
        8_000_000.0,
        0,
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
        0,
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
        owner: "test".to_string(),
        pen: 1.0,
    };
    let got = decide(&slow, 8_000_000.0, 0, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Shed);
    assert_eq!(got.at, slow.pos, "shed 从当前进度切，已缓冲字节不重下");
    // 最快段/已完成段不动刀。
    let mut fast = slow;
    fast.rate = Some(8_000_000.0);
    assert!(decide(&fast, 8_000_000.0, 0, now, &Policy::default()).is_none());
    fast.done = true;
    fast.rate = Some(1_000_000.0);
    assert!(decide(&fast, 8_000_000.0, 0, now, &Policy::default()).is_none());
}

/// 公式切：最佳切尾量让留下与切走同时跑完；快通道有效速度打折切量随之缩小。
#[test]
fn cutter_trims_by_optimal_cut_formula() {
    use super::cutter::{decide, Policy, Reason};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let mk = |remaining: u64, pen: f64| CutView {
        start: 0,
        pos: 500,
        end: 500 + remaining,
        begin: now - Duration::from_millis(300),
        first_at: Some(now - Duration::from_millis(200)),
        rate: Some(3_000_000.0), // 慢于最优但 8/3 高于 1/4 → 不到 shed
        stalled: None,
        done: false,
        cut: false,
        owner: "test".to_string(),
        pen,
    };
    // P=0：C = R × V_fast/(V_fast+V_slow) = 2M × 8/11 = 1_454_545；留 545_455 原地跑。
    let got = decide(&mk(2_000_000, 1.0), 8_000_000.0, 0, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Trim);
    assert_eq!(got.at, 500 + 545_455, "切走 1454545，两边同时跑完");
    // 快通道自己也在抖（有效速度被惩罚折算到 4M）：切量缩小到 2M×4/7。
    let got2 = decide(&mk(2_000_000, 1.0), 4_000_000.0, 0, now, &Policy::default()).unwrap();
    assert_eq!(got2.at, 500 + 857_143, "快通道打折后切量 1142857，留 857143");
    // 爬坡占大头：留尾自己跑完不比快通道爬坡久 → 切 0 不动刀。
    assert!(decide(&mk(2_000_000, 1.0), 8_000_000.0, 20_000, now, &Policy::default()).is_none());
    // 小于 2×min_split：切碎无意义，不动刀。
    assert!(decide(&mk(20_000, 1.0), 8_000_000.0, 0, now, &Policy::default()).is_none());
}

/// 手算例题对表：V_slow=1MB/s、V_fast=10MB/s、爬坡 1s、R=100MB → 切走 90MB 留 10MB。
#[test]
fn cutter_optimal_cut_matches_hand_example() {
    use super::cutter::{decide, Policy, Reason};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let v = CutView {
        start: 0,
        pos: 0,
        end: 100_000_000,
        begin: now - Duration::from_millis(100),
        first_at: Some(now - Duration::from_millis(100)),
        rate: Some(1_000_000.0),
        stalled: None,
        done: false,
        cut: false,
        owner: "slow.test".to_string(),
        pen: 1.0,
    };
    let got = decide(&v, 10_000_000.0, 1_000, now, &Policy::default()).unwrap();
    assert_eq!(got.reason, Reason::Trim);
    assert_eq!(got.at, 10_000_000, "切 90MB 交快通道，留 10MB 两边同时到");
}

#[test]
fn watchdog_fires_after_1s_stall_with_cooldown() {
    use super::cutter::{watchdog_due, Policy};
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let p = Policy::default();
    // 没停滞/刚停 0.5s：不拨。
    assert!(!watchdog_due(None, None, now, &p));
    assert!(!watchdog_due(Some(Duration::from_millis(500)), None, now, &p));
    // 停满 1s：拨。
    assert!(watchdog_due(Some(Duration::from_secs(1)), None, now, &p));
    // 冷却期内不再拨（一条停滞期只拨一次）；10s 过后仍堵才允许再拨。
    let stalled = Some(Duration::from_secs(3));
    assert!(!watchdog_due(stalled, Some(now - Duration::from_secs(5)), now, &p));
    assert!(watchdog_due(stalled, Some(now - Duration::from_secs(11)), now, &p));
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
