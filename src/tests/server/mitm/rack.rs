//! 通道架户口本测试：状态机（开工/收工/除名）、排队账、候选视图、列头账、计数器共享；
//! 本机 duplex 对拉 h1.1 握手造真通道，无真网。

use super::*;
use crate::server::mitm::download::download_picker::stock_put;
use crate::server::protocol;
use crate::server::protocol::BoxBody;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
fn uniq(tag: &str) -> String {
    format!("https://rack-test.test/{tag}-{}", TEST_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// 造合法 H1Upstream：本机 duplex 对拉 http1 握手，无真网。
fn mk_up() -> H1Upstream {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let (client_io, server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(|_: hyper::Request<hyper::body::Incoming>| async {
                Ok::<_, std::convert::Infallible>(
                    hyper::Response::builder()
                        .body(BoxBody::new(
                            http_body_util::Empty::<bytes::Bytes>::new().map_err(std::io::Error::other),
                        ))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), svc)
                .await;
        });
        let (send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .expect("duplex h1 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        H1Upstream { close: std::sync::Arc::new(tokio::sync::Notify::new()), send }
    })
}

fn fake_chan(_tag: &str, name: Option<&str>) -> Channel {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut c = new_channel(name.map(str::to_string), format!("1.2.3.{}", n % 250 + 1), mk_up(), None);
    c.ramp = Some(Duration::from_millis(50 + n % 100));
    c
}

/// 来源快照：镜像/直连各归各列，缺席来源不报虚假空列。
#[test]
fn snapshot_groups_by_source_and_omits_absent() {
    let key = uniq("snapshot");
    let mirror = fake_chan("m", Some("mirror-A"));
    let direct = fake_chan("d", None);
    stock_put(&key, vec![mirror, direct]);

    let snap = snapshot(&key);
    let by: std::collections::HashMap<&str, &SourceView> =
        snap.iter().map(|v| (v.source.as_str(), v)).collect();
    assert_eq!(by.len(), 2, "镜像与直连各一列，缺席来源不出现");
    assert_eq!(by.get("mirror-A").unwrap().chans.len(), 1);
    assert_eq!(by.get("直连").unwrap().chans.len(), 1);
    assert!(by.get("mirror-B").is_none(), "没拨过的来源不报整列");
    let absent = snapshot(&uniq("nobody"));
    assert!(absent.is_empty(), "没账的文件报空矩阵");
}

/// 状态机：入架即空闲；开工连接移出置忙碌；收工连接交回置空闲；除名划掉户口。
#[test]
fn activate_park_retire_state_cycle() {
    let key = uniq("cycle");
    let c = fake_chan("c", Some("mirror-A"));
    let id = c.id;
    stock_put(&key, vec![c]);

    // 空闲：连接在户口（快照可见 Idle）。
    let snap = snapshot(&key);
    assert_eq!(snap[0].chans[0].state, SlotState::Idle);

    // 开工：连接随身带走，户口置忙碌；同一时刻再 take 领不到（已忙）。
    let mut got = take(&key, 1);
    assert_eq!(got.len(), 1, "空闲的领得到");
    assert_eq!(got[0].id, id);
    assert_eq!(snapshot(&key)[0].chans[0].state, SlotState::Busy);
    assert!(take(&key, 1).is_empty(), "忙碌的领不到");

    // 收工：连接交回置空闲，再领得到（这一次领出后顺便验证忙碌）。
    restock(&key, got.pop().unwrap());
    assert_eq!(snapshot(&key)[0].chans[0].state, SlotState::Idle);
    let again = take(&key, 1).pop().unwrap();
    assert_eq!(snapshot(&key)[0].chans[0].state, SlotState::Busy);

    // 除名：户口划掉。
    retire_chan(&key, again.id);
    drop(again);
    assert!(snapshot(&key)[0].chans.is_empty(), "除名后户口为空");
}

/// 排队账：忙碌通道接片挂队列，快照可见排队字节总和，取走即减。
#[test]
fn queue_accounting_tracks_pending_slices() {
    let key = uniq("queue");
    let c = fake_chan("c", Some("mirror-A"));
    stock_put(&key, vec![c]);
    let id = take(&key, 1).pop().unwrap().id;

    let job = |n: u64| SliceJob {
        req: hyper::Request::builder()
            .method(http::Method::GET)
            .uri("https://x.test/f")
            .body(protocol::empty_body())
            .unwrap(),
        tx: tokio::sync::oneshot::channel().0,
        bytes: n,
    };
    assert!(enqueue(&key, id, job(100)));
    assert!(enqueue(&key, id, job(200)));
    assert_eq!(snapshot(&key)[0].chans[0].queued_bytes, 300, "排队字节入账");

    let got = dequeue(&key, id).expect("队头取走");
    assert_eq!(got.bytes, 100, "先来先服务");
    assert_eq!(snapshot(&key)[0].chans[0].queued_bytes, 200, "取走即减");
}

/// 候选视图：在架通道（含忙碌）逐条报，每来源恒附一个新建虚拟位（新建永远参赛）。
#[test]
fn candidates_report_chans_and_always_new() {
    let key = uniq("cand");
    let mirror = fake_chan("m", Some("mirror-A"));
    let direct = fake_chan("d", None);
    let mirror_id = mirror.id;
    stock_put(&key, vec![mirror, direct]);

    let sources = ["mirror-A", "直连"];
    let mut cands = candidates(&key, &sources);
    // mirror-A：1 在架 + 1 新建；直连：1 在架 + 1 新建。
    assert_eq!(cands.len(), 4);
    let mirror_live = cands.iter().find(|c| c.chan_id == Some(mirror_id)).unwrap();
    assert!(!mirror_live.busy, "待命通道报空闲");
    let mirror_new = cands.iter().filter(|c| c.chan_id.is_none()).count();
    assert_eq!(mirror_new, 2, "两个来源各一个新建虚拟位");

    // 开工后候选报忙碌。
    let _ = take(&key, 1);
    cands = candidates(&key, &sources);
    let busy = cands.iter().filter(|c| c.chan_id.is_some() && c.busy).count();
    assert_eq!(busy, 1, "开工的报忙碌");
}

/// 列头账：建连估计随拨号成绩滑动平均；爬坡记忆由收工/竞速回写。
#[test]
fn column_head_tracks_dial_and_ramp_memory() {
    let key = uniq("head");
    let c = fake_chan("c", Some("mirror-A"));
    stock_put(&key, vec![c]);

    // 拨号成绩回写列头（纯逻辑，不经真网）。
    note_dial(&key, "mirror-A", "5.6.7.8", Duration::from_millis(400));
    let snap = snapshot(&key);
    let h = snap.iter().find(|v| v.source == "mirror-A").unwrap();
    assert_eq!(h.locked_ip, "5.6.7.8");
    assert_eq!(h.dial_est_ms, Some(400));

    // 第二次拨号成绩：滑动平均（0.75*400 + 0.25*800 = 500）。
    note_dial(&key, "mirror-A", "5.6.7.8", Duration::from_millis(800));
    let h = snapshot(&key).into_iter().find(|v| v.source == "mirror-A").unwrap();
    assert_eq!(h.dial_est_ms, Some(500), "建连估计滑动平均");

    // 爬坡回写：户口与来源记忆同更（ECT 新建候选的爬坡项用）。
    let id = take(&key, 1).pop().unwrap().id;
    set_ramp(&key, id, Duration::from_millis(120));
    let cands = candidates(&key, &["mirror-A"]);
    let new_seat = cands.iter().find(|c| c.chan_id.is_none()).unwrap();
    assert_eq!(new_seat.ramp, Some(Duration::from_millis(120)), "新建位的爬坡用来源记忆");
}

/// 计数器共享：供数包手里的交付计数，收工再领仍是同一份（助手读的永远是最新的）。
#[test]
fn counter_shared_across_park_cycles() {
    let key = uniq("counter");
    let c = fake_chan("c", Some("mirror-A"));
    stock_put(&key, vec![c]);

    let pkg = take(&key, 1).pop().unwrap();
    pkg.counter.fetch_add(1234, Ordering::Relaxed);
    restock(&key, pkg);

    let pkg2 = take(&key, 1).pop().unwrap();
    assert_eq!(pkg2.counter.load(Ordering::Relaxed), 1234, "同一 Arc，供数方加、户口看得见");
}

/// 账户统一：镜像通道入架后从架开工，架是唯一户口本；忙碌数即在外数。
#[test]
fn unified_account_mirror_in_and_out() {
    let key = uniq("unified");
    let m = fake_chan("m", Some("mirror-C"));
    let id = m.id;
    stock_put(&key, vec![m]);
    assert_eq!(borrowed_count(&key), 0, "全空闲时在途为 0");

    let taken = take(&key, 1);
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].id, id);
    assert_eq!(taken[0].label(), "mirror-C");
    assert_eq!(borrowed_count(&key), 1, "开工即忙碌，在途 +1");
    restock(&key, taken.into_iter().next().unwrap());
    assert_eq!(borrowed_count(&key), 0, "收工回空闲");
}

/// 甩单出局：标记后新建虚拟位消失（这个资产永不再选它）；
/// 甩单环（真源也出过局）不再回炉；真源登记后新建位出现。
#[test]
fn kicked_source_never_selected_again() {
    let key = uniq("kick");
    assert!(!candidates(&key, &["mirror-A"]).is_empty(), "正常来源有新建位");

    mark_kicked(&key, "mirror-A");
    assert!(source_kicked(&key, "mirror-A"), "出局标记生效");
    assert!(
        candidates(&key, &["mirror-A"]).is_empty(),
        "出局源不再生成新建位（永不再选）"
    );

    // 甩单环：真源 mirror-B 也出过局后，甩单记账不得让它回炉。
    mark_kicked(&key, "mirror-B");
    note_jump_source(&key, "mirror-B");
    assert!(source_kicked(&key, "mirror-B"), "出局的真源不回炉");
    assert!(
        candidates(&key, &["mirror-B"]).is_empty(),
        "回炉失败的真源照样不参赛"
    );

    // 正常真源：登记即有户口，没通道时新建位照常生成。
    note_jump_source(&key, "mirror-C");
    assert!(!source_kicked(&key, "mirror-C"));
    assert!(!candidates(&key, &["mirror-C"]).is_empty(), "真源登记后参赛");
    assert!(!has_source_chan(&key, "mirror-C"), "登记不等于有通道");
}

/// 会话收尸：evict 整桶除名（Idle 行连接断），has_busy 只看供数中的行。
#[test]
fn evict_clears_bucket_and_busy_check() {
    let key = uniq("evict");
    let m = fake_chan("m", Some("mirror-A"));
    stock_put(&key, vec![m]);
    assert!(!has_busy(&key), "全空闲不算供数中");
    let pkg = take(&key, 1).pop().unwrap();
    assert!(has_busy(&key), "开工即供数中");

    evict(&key);
    assert!(candidates(&key, &["mirror-A"]).len() == 1, "整桶除名后只剩新建位");
    assert!(!has_busy(&key), "桶没了自然无供数");
    drop(pkg);
}
