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
fn cutter_fault_timeline_per_channel() {
    use super::cutter::{fault_at, Policy};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let p = Policy::default();
    let view = |begin: Instant, first_at: Option<Instant>, stalled: Option<Duration>| CutView {
        start: 0,
        pos: 1_000,
        end: 4_000_000,
        begin,
        first_at,
        rate: None,
        ramp: 0,
        stalled,
        done: false,
        cut: false,
        owner: "test".to_string(),
    };
    // 爬坡超时：2.6s 还没首帧 → 整段让出 + 摘出。
    let got = fault_at(
        &view(now - Duration::from_millis(2600), None, None),
        now,
        &p,
    )
    .unwrap();
    assert_eq!(got, 1_000, "爬坡 2.5s 预算耗尽，整段让出");
    // 爬坡中还在预算内（1s）：不摘不切，继续等首帧。
    assert!(fault_at(
        &view(now - Duration::from_millis(1000), None, None),
        now,
        &p,
    )
    .is_none());
    // 首帧后 2s 没字节 → 中途故障，尾巴让出。
    let got = fault_at(
        &view(
            now - Duration::from_secs(4),
            Some(now - Duration::from_secs(3)),
            Some(Duration::from_secs(2)),
        ),
        now,
        &p,
    )
    .unwrap();
    assert_eq!(got, 1_000);
    // 首帧后才停 1s：不到故障线，看门狗的辖区。
    assert!(fault_at(
        &view(
            now - Duration::from_secs(4),
            Some(now - Duration::from_secs(3)),
            Some(Duration::from_secs(1)),
        ),
        now,
        &p,
    )
    .is_none());
}

/// 慢不切：只慢但没有"爬坡超时/2s 没字节"故障的段，刀不动（慢归 ECT 打分管）。
#[test]
fn cutter_never_cuts_for_slowness() {
    use super::cutter::{fault_at, Policy};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let slow = CutView {
        start: 0,
        pos: 1_000_000,
        end: 5_000_000,
        begin: now - Duration::from_secs(4),
        first_at: Some(now - Duration::from_secs(3)),
        rate: Some(1_000_000.0),
        ramp: 0,
        stalled: None,
        done: false,
        cut: false,
        owner: "test".to_string(),
    };
    assert!(fault_at(&slow, now, &Policy::default()).is_none(), "只慢不故障不动刀");
}

/// 校准切尾公式手算例题：V_slow=1MB/s、V_fast=10MB/s、爬坡 1s、R=100MB → 切走 90MB 留 10MB。
#[test]
fn calibration_cut_matches_hand_example() {
    use super::cutter::{calibration_cut, calibration_cuts};
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    assert_eq!(
        calibration_cut(100_000_000, 1_000_000.0, 10_000_000.0, 1.0),
        Some(90_000_000)
    );
    // 爬坡占大头：留尾自己跑完不比快通道爬坡久 → 切 0。
    assert_eq!(calibration_cut(900_000, 100_000.0, 100_000.0, 20.0), None);

    // 第一刀只切已交卷且慢于最快的活段；未交卷/并列最快/已 done 的不动。
    let now = Instant::now();
    let mk = |start: u64, rate: Option<f64>, done: bool| CutView {
        start,
        pos: start,
        end: start + 100_000_000,
        begin: now - Duration::from_millis(600),
        first_at: Some(now - Duration::from_millis(500)),
        rate,
        ramp: 1000,
        stalled: None,
        done,
        cut: false,
        owner: format!("seg{start}.test"),
    };
    let fast = mk(0, Some(10_000_000.0), false);
    let slow = mk(100_000_000, Some(1_000_000.0), false);
    let unrated = mk(200_000_000, None, false);
    let finished = mk(300_000_000, Some(10_000_000.0), true);
    let cuts = calibration_cuts(&[fast, slow, unrated, finished], 10_000_000.0, 1.0);
    assert_eq!(cuts.len(), 1, "只有慢的活段动刀");
    assert_eq!(cuts[0].start, 100_000_000);
    assert_eq!(cuts[0].at, 100_000_000 + 10_000_000, "切 90MB 交回派发器");
}

/// 切尾器机器人一拍全流程（每通道独立时间线）：
/// 首拍摘出爬坡超时者；≥2 通道交卷按公式校准切；锁死后待机只认故障。
#[test]
fn cutter_first_shot_drops_unmeasured_then_calibrates() {
    use super::cutter::Cutter;
    use super::merge::CutView;
    use std::time::{Duration, Instant};
    let mut c = Cutter::new();
    let t0 = Instant::now();
    let mk =
        |start: u64, owner: &str, first_at: Option<Instant>, rate: Option<f64>, stalled: Option<Duration>| {
            CutView {
                start,
                pos: start,
                end: start + 100_000_000,
                begin: t0,
                first_at,
                rate,
                ramp: if owner == "fast.test" { 1000 } else { 0 },
                stalled,
                done: false,
                cut: false,
                owner: owner.to_string(),
            }
        };
    // 首拍（+600ms）：快/慢通道交卷（首帧 +100ms，窗 +600ms 落定）——
    // ghost 首帧没到但还在 2.5s 爬坡预算内：不摘不切（急不得），公式切慢的 slow。
    let views = vec![
        mk(0, "fast.test", Some(t0 + Duration::from_millis(100)), Some(10_000_000.0), None),
        mk(50_000_000, "slow.test", Some(t0 + Duration::from_millis(100)), Some(1_000_000.0), None),
        mk(100_000_000, "ghost.test", None, None, None),
    ];
    let a = c.evaluate(&views, t0 + Duration::from_millis(600));
    assert!(a.drop_channels.is_empty(), "ghost 还在爬坡预算内");
    assert_eq!(a.cuts.len(), 1, "两通道交卷有差距，公式切慢的");
    assert_eq!(a.cuts[0].at, 60_000_000, "slow 段留 10MB 原地跑，切 90MB");
    // 第二拍（+2.6s）：ghost 爬坡 2.5s 超时 → 摘出 + 整段让出；校准已锁死，slow 不再挨刀。
    let views2 = vec![
        mk(0, "fast.test", Some(t0 + Duration::from_millis(100)), Some(10_000_000.0), None),
        mk(50_000_000, "slow.test", Some(t0 + Duration::from_millis(100)), Some(1_000_000.0), None),
        mk(100_000_000, "ghost.test", None, None, None),
    ];
    let a2 = c.evaluate(&views2, t0 + Duration::from_millis(2600));
    assert_eq!(a2.drop_channels, vec!["ghost.test".to_string()], "爬坡 2.5s 超时摘出");
    assert_eq!(a2.cuts.len(), 1, "ghost 整段让出");
    assert_eq!(a2.cuts[0].start, 100_000_000, "让出的是 ghost 的段");
    assert!(c.is_dropped("ghost.test"), "摘出名册生效");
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
