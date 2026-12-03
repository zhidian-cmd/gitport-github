//! 通道架账本测试（阶段一 5 个钉子）：来源快照、点名领、速度回写衰减、
//! 列头账、账户统一。用本机 duplex 对拉 h1.1 握手造真通道，无真网。

use super::*;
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

fn fake_chan(key: &str, name: Option<&str>, id_hint: u64) -> Channel {
    let c = new_channel(name.map(str::to_string), format!("1.2.3.{id_hint}"), mk_up(), None);
    // 用 hint 覆盖编号不便（私有 id），这里不依赖具体编号，只要求唯一。
    let _ = key;
    c
}

/// 钉子 1：来源快照——镜像/直连各归各列，缺席来源不出现（不报虚假列）。
#[test]
fn snapshot_groups_by_source_and_omits_absent() {
    let key = uniq("snapshot");
    let mirror = fake_chan(&key, Some("mirror-A".into()), 1);
    let direct = fake_chan(&key, None, 2);
    put(&key, vec![mirror, direct]);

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

/// 钉子 2：点名领——按编号精确领指定那条，领走在外数 +1；归还/弃置都核销。
#[test]
fn take_by_id_picks_exact_and_settles() {
    let key = uniq("byid");
    let a = fake_chan(&key, Some("mirror-A".into()), 1);
    let b = fake_chan(&key, Some("mirror-B".into()), 2);
    let (id_a, id_b) = (a.id, b.id);
    put(&key, vec![a, b]);
    assert_eq!(borrowed_count(&key), 0);

    let got = take_by_id(&key, id_b).expect("按编号领到 B");
    assert_eq!(got.id, id_b, "领指定的不领错的");
    assert_eq!(got.label(), "mirror-B");
    assert_eq!(borrowed_count(&key), 1, "领走在外的计数 +1");

    let left = snapshot(&key);
    assert_eq!(left.iter().map(|v| v.chans.len()).sum::<usize>(), 1, "架里只剩 A");
    assert!(left.iter().all(|v| v.chans[0].0 != id_b));

    // 归还：在外数回退，通道回架。
    restock(&key, got);
    assert_eq!(borrowed_count(&key), 0, "归还在外数 -1");
    assert_eq!(snapshot(&key).iter().map(|v| v.chans.len()).sum::<usize>(), 2);

    // 再点名领一次 + 弃置：在外数同样回退。
    let got2 = take_by_id(&key, id_a).expect("再领 A");
    assert_eq!(got2.id, id_a);
    assert_eq!(borrowed_count(&key), 1);
    drop(got2);
    retire(&key);
    assert_eq!(borrowed_count(&key), 0, "弃置核销在外数");
}

/// 钉子 3：速度回写 + 30 秒衰减——回写成绩进快照，旧成绩读出来按窗缩水。
#[test]
fn write_speed_decays_over_window() {
    let key = uniq("speed");
    let c = fake_chan(&key, Some("mirror-A".into()), 1);
    let id = c.id;
    put(&key, vec![c]);

    assert!(write_speed(&key, id, 2_000_000), "回写稳态速度成功");
    let fresh = snapshot(&key)[0].chans[0].1.expect("读到速度");
    assert!(fresh > 1_900_000, "刚回写接近原值");

    // 把采样时刻人为挪到 15 秒前（窗中点），读数应约半。
    {
        let mut g = rlock();
        let sample = g.stock.get_mut(key.as_str()).unwrap()[0].speed.as_mut().unwrap();
        sample.at = Instant::now() - Duration::from_secs(15);
    }
    let half = snapshot(&key)[0].chans[0].1.expect("衰减后仍有值");
    assert!(half < fresh / 2 + 50_000 && half > fresh / 2 - 50_000, "半窗约半速");

    // 挪到 31 秒前（超窗），读数归零。
    {
        let mut g = rlock();
        let sample = g.stock.get_mut(key.as_str()).unwrap()[0].speed.as_mut().unwrap();
        sample.at = Instant::now() - Duration::from_secs(31);
    }
    let zero = snapshot(&key)[0].chans[0].1.expect("超窗给 0 而非 None");
    assert_eq!(zero, 0, "超 30 秒衰减到 0");
}

/// 钉子 4：列头账——建连估计随拨号成绩更新，历史平均速度随派活更新，缺席列头能报数。
#[test]
fn column_head_tracks_dial_and_hist_speed() {
    let key = uniq("head");
    let c = fake_chan(&key, Some("mirror-A".into()), 1);
    put(&key, vec![c]);

    // 拨号成绩回写列头（纯逻辑函数，不经真网）。
    note_dial(&key, "mirror-A", "5.6.7.8", Duration::from_millis(400));
    note_hist_speed(&key, "mirror-A", 1_000_000);
    let snap = snapshot(&key);
    let h = snap.iter().find(|v| v.source == "mirror-A").unwrap();
    assert_eq!(h.locked_ip, "5.6.7.8");
    assert_eq!(h.dial_est_ms, Some(400));
    assert!(h.hist_bps.unwrap() >= 999_000, "刚回写的历史速度接近原值");

    // 第二次拨号成绩：滑动平均（0.75*400 + 0.25*800 = 500）。
    note_dial(&key, "mirror-A", "5.6.7.8", Duration::from_millis(800));
    let h = snapshot(&key).into_iter().find(|v| v.source == "mirror-A").unwrap();
    assert_eq!(h.dial_est_ms, Some(500), "建连估计滑动平均");

    // 缺席来源的列头：快照里不出现（不报虚假列、报数不 panic）。
    let snap = snapshot(&key);
    assert!(snap.iter().all(|v| v.source != "never-seen"), "没交往过的来源不列出来");
}

/// 钉子 5：账户统一——镜像通道入架后从架领出，架是唯一账本。
#[test]
fn unified_account_mirror_in_and_out() {
    let key = uniq("unified");
    let m = fake_chan(&key, Some("mirror-C".into()), 1);
    let id = m.id;
    // 镜像拨成后入架（rally 产出走 put）。
    put(&key, vec![m]);
    assert_eq!(snapshot(&key).iter().map(|v| v.chans.len()).sum::<usize>(), 1);

    // 从架领出（统一入口 take），同文件再无第二本账可查。
    let taken = take(&key, 1);
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].id, id);
    assert_eq!(taken[0].label(), "mirror-C");
    assert!(snapshot(&key).iter().map(|v| v.chans.len()).sum::<usize>() == 0);
    assert_eq!(borrowed_count(&key), 1);
    restock(&key, taken.into_iter().next().unwrap());
    assert_eq!(borrowed_count(&key), 0);
}
