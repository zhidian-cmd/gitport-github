//! 智能助手测试：结算纯函数 + 秒针滚动测速（忙碌滚动结算/收工尾段补记/候选接线）。
//! 本机 duplex 对拉 h1.1 握手造真通道，无真网；秒针是全局单例，靠唯一 URL 隔离各测试。

use super::*;
use crate::server::mitm::download::rack;
use crate::server::protocol::BoxBody;
use crate::server::upstream::H1Upstream;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
fn uniq(tag: &str) -> String {
    format!("https://speedman-test.test/{tag}-{}", TEST_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// 造合法 H1Upstream：本机 duplex 对拉 http1 握手，无真网（与通道架测试同手法）。
async fn mk_up() -> H1Upstream {
    let (client_io, server_io) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let svc = hyper::service::service_fn(|_: hyper::Request<hyper::body::Incoming>| async {
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .body(BoxBody::new(
                        http_body_util::Empty::<bytes::Bytes>::new()
                            .map_err(std::io::Error::other),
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
    H1Upstream { close: Arc::new(tokio::sync::Notify::new()), send }
}

/// 造一条忙碌通道（入架即开工），交回供数包与计数器手柄。
async fn busy_chan(key: &str, source: Option<&str>) -> (rack::Channel, Arc<AtomicU64>) {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let ch = rack::new_channel(
        source.map(str::to_string),
        format!("1.2.3.{}", n % 250 + 1),
        mk_up().await,
        None,
    );
    let cnt = Arc::clone(&ch.counter);
    assert!(rack::register_busy(key, &ch), "入架即开工");
    (ch, cnt)
}

/// 结算纯函数：零字节不记；速度 = 字节 ÷ 秒（整除截断）。
#[test]
fn settle_math() {
    assert_eq!(settle(0, std::time::Duration::from_secs(1)), None, "零字节不记");
    assert_eq!(settle(1000, std::time::Duration::from_secs(1)), Some(1000));
    assert_eq!(settle(500, std::time::Duration::from_millis(500)), Some(1000));
    assert_eq!(settle(1, std::time::Duration::from_secs(2)), Some(0), "整除截断");
}

/// 查无此通道：没有记忆就不编造速度。
#[test]
fn unknown_chan_has_no_speed() {
    assert_eq!(chan_speed("https://speedman-test.test/none", 999), None);
    assert_eq!(source_speed("https://speedman-test.test/none", "mirror-X"), None);
}

/// 忙碌滚动：第一轮 tick 建立游标，供字节后下一轮结算；通道与来源记忆同步有值。
#[tokio::test]
async fn busy_rolling_settlement_feeds_chan_and_source_memory() {
    let key = uniq("roll");
    let (ch, cnt) = busy_chan(&key, Some("mirror-A")).await;
    let id = ch.id;
    ensure_started(); // 先起秒针（chan_speed 在尾部才第一次问，不能等它起针）

    // 第一轮 tick：只见零字节，建立游标（此刻还没有速度记忆）。
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    let busy_rows =
        rack::watch_scan().into_iter().filter(|r| r.url == key && r.busy).count();
    assert_eq!(busy_rows, 1, "户口在架且忙碌，助手看得见");

    // 供 10KB，再等一轮 tick：结算 10KB ÷ ~1s。
    cnt.fetch_add(10_000, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;

    let spd = chan_speed(&key, id).expect("忙碌通道有速度记忆");
    assert!(spd > 0, "速度非零");
    let src = source_speed(&key, "mirror-A").expect("来源记忆同步更新");
    assert_eq!(src, spd, "通道与来源记忆同源同值");
}

/// 忙满 1s 零字节：如实报 0（竞速靠它把头快体慢的腿判出局）。
#[tokio::test]
async fn zero_byte_busy_reports_zero_after_a_second() {
    let key = uniq("zero");
    let (ch, _cnt) = busy_chan(&key, Some("mirror-Z")).await;
    let id = ch.id;

    // 第一轮 tick：只见零字节，建立游标（此刻还没有速度记忆）。
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    tick();
    assert_eq!(chan_speed(&key, id), None, "第一轮只见游标");

    // 第二轮 tick（距游标起算已过 1s、仍零字节）：如实报 0。
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    tick();
    assert_eq!(chan_speed(&key, id), Some(0), "忙满 1s 零字节如实报 0");

    // 恢复出字节：下一轮用真实速度覆盖 0。
    _cnt.fetch_add(10_000, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    tick();
    let spd = chan_speed(&key, id).expect("出字节后有真实速度");
    assert!(spd > 0, "真实速度覆盖 0");
}

/// 收工尾段：忙碌期供的字节，转空闲后的下一轮按实际时长补记。
#[tokio::test]
async fn done_tail_settles_on_closing() {
    let key = uniq("tail");
    let (ch, cnt) = busy_chan(&key, Some("mirror-B")).await;
    let id = ch.id;
    ensure_started(); // 先起秒针

    // 第一轮 tick 建立游标。
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;

    // 供 20KB 后立刻收工（转空闲），尾段字节等下一轮补记。
    cnt.fetch_add(20_000, Ordering::Relaxed);
    rack::restock(&key, ch);
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;

    let spd = chan_speed(&key, id).expect("收工尾段有速度记忆");
    assert!(spd > 0, "尾段速度非零");
    assert!(source_speed(&key, "mirror-B").is_some(), "来源记忆随尾段更新");
}

/// 候选接线：在架候选的速度转问助手，新建虚拟位的速度用来源记忆。
#[tokio::test]
async fn candidates_pull_speeds_through_rack() {
    let key = uniq("wire");
    let (ch, cnt) = busy_chan(&key, Some("mirror-W")).await;
    let id = ch.id;
    ensure_started(); // 先起秒针

    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    cnt.fetch_add(10_000, Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;

    let cands = rack::candidates(&key, &["mirror-W"]);
    let live = cands.iter().find(|c| c.chan_id == Some(id)).expect("在架候选在列");
    let spd = chan_speed(&key, id).expect("忙碌通道有速度记忆");
    assert_eq!(live.speed_bps, Some(spd), "在架候选速度转问助手");
    let new_seat = cands.iter().find(|c| c.chan_id.is_none()).expect("新建位恒在");
    let src = source_speed(&key, "mirror-W").expect("来源记忆有值");
    assert_eq!(new_seat.speed_bps, Some(src), "新建位速度用来源记忆");
}
