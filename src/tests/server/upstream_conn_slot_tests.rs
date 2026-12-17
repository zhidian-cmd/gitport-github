use super::*;
use crate::pool::ledger::{
    cached_for_host, conn_pool, drop_h2_id, spawn_conn_driver, store_h2, ConnDriver, H2Upstream,
    NEXT_ID,
};
use crate::server::upstream::empty_body;
use crate::server::upstream::h2_send;
use crate::util::lock;
use std::sync::atomic::AtomicU32;

/// 造合法 H2Upstream：本机 duplex 对拉 h2 握手，无真网。
async fn mk_up(ip: &str) -> H2Upstream {
    let (client_io, server_io) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let _ = h2::server::handshake(server_io).await;
    });
    let (send, conn) = h2::client::handshake(client_io).await.expect("duplex 握手");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    H2Upstream {
        ip: ip.to_string(),
        id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        hosts: vec![ip.to_string()],
        inflight: Arc::new(AtomicU32::new(0)),
        close: std::sync::Arc::new(tokio::sync::Notify::new()),
        send,
    }
}

/// 造能回 200 并把 `:authority` 回显到响应头的活连接。
async fn live_conn(ip: &str) -> H2Upstream {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let Ok(mut conn) = h2::server::handshake(server_io).await else {
            return;
        };
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let auth = req
                .uri()
                .authority()
                .map(|a| a.to_string())
                .unwrap_or_default();
            let resp = http::Response::builder()
                .status(200)
                .header("x-seen-authority", auth)
                .body(())
                .unwrap();
            if let Ok(mut send) = respond.send_response(resp, false) {
                let _ = send.send_data(Bytes::from_static(b"ok"), true);
            }
        }
    });
    let (send, conn) = h2::client::handshake(client_io).await.expect("client 握手");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    H2Upstream {
        ip: ip.to_string(),
        id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        hosts: vec![ip.to_string()],
        inflight: Arc::new(AtomicU32::new(0)),
        close: std::sync::Arc::new(tokio::sync::Notify::new()),
        send,
    }
}

/// 池按 id 存：一条通道一个坑，同 IP 两条也各占一坑、互不覆盖。
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn one_channel_one_slot_by_id() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let ip = "9.9.9.1";
    let first = mk_up(ip).await;
    let first_id = first.id;
    assert_eq!(store_h2(first.clone()).id, first_id, "第一条应入库");

    let second = mk_up(ip).await;
    let second_id = second.id;
    assert_eq!(store_h2(second.clone()).id, second_id, "同 IP 第二条按 id 另占一坑");
    {
        let g = lock(conn_pool());
        assert!(g.get(&first_id).is_some(), "第一条应还在池");
        assert!(g.get(&second_id).is_some(), "第二条也应入池");
        assert_eq!(g.len(), 2, "两条通道应各占一坑");
    }

    for _ in 0..4 {
        let up = cached_for_host(ip).expect("通道应在池");
        assert!(
            up.id == first_id || up.id == second_id,
            "重复取应是池里两条之一"
        );
    }
    drop_h2_id(first_id);
    drop_h2_id(second_id);
    assert!(
        cached_for_host(ip).is_none(),
        "两条都摘后应回 None 走重建"
    );
}

/// 在途计数跟着响应体走：body 没消费完算占用，丢弃后必须归还，不能留幽灵占位。
#[tokio::test]
async fn inflight_count_follows_response_body_lifecycle() {
    let ip = "9.9.4.3";
    let up = live_conn(ip).await;
    let order = std::sync::atomic::Ordering::Relaxed;
    assert_eq!(up.inflight.load(order), 0);
    let req = hyper::Request::builder()
        .method("GET")
        .uri("https://probe.example/")
        .body(empty_body())
        .unwrap();
    let resp = h2_send(&up, &req, &None).await.expect("请求应成功");
    assert_eq!(up.inflight.load(order), 1, "响应体还在，槽位算占用");
    drop(resp);
    assert_eq!(up.inflight.load(order), 0, "body 丢弃后必须归还槽位");
}

/// v2 复用单元 = IP：给定候选 IP 集合，池里任一命中都可复用，:authority 保持目标 host。
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn shared_conn_keeps_target_authority_across_hosts() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let ip = "9.9.6.1";
    let donor = live_conn(ip).await;
    let donor_id = donor.id;
    store_h2(donor);
    // 同一 IP 先后服务两个不同的目标 host。
    for target in [
        "avatars.test-authority.githubusercontent.com",
        "raw.test-authority.githubusercontent.com",
    ] {
        let out = hyper::Request::builder()
            .method("GET")
            .uri(format!("https://{target}/u/1?s=40"))
            .body(empty_body())
            .unwrap();
        let resp = h2_send(&cached_for_host(ip).unwrap(), &out, &None)
            .await
            .expect("共享连接请求应成功");
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("x-seen-authority")
                .and_then(|v| v.to_str().ok()),
            Some(target),
            "共享连接上 :authority 必须仍是目标 host"
        );
    }
    let _ = lock(conn_pool()).remove(&donor_id);
}

/// 一次性探针（手动跑真网）：每个边缘 IP 对每个内容域名建 h2 发 HEAD 看状态码；cargo test probe_content_edges -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn probe_content_edges() {
    use crate::robot::hands::dial_one;
    use crate::server::upstream::empty_body;
    use crate::robot::h2_from_dialed;
    use crate::server::upstream::h2_send;
    use std::sync::Arc;
    use std::time::Duration;

    // 真实资源路径：只有能取到内容才算"支持"，根路径的 404/302 说明不了问题。
    let domains = [
        ("avatars.githubusercontent.com", "/u/1?v=4"),
        ("raw.githubusercontent.com", "/git/git/master/README.md"),
        ("docs.github.com", "/en/get-started"),
        ("octocat.github.io", "/"),
        ("github.com", "/"),
    ];
    let log: crate::util::LogFn = Arc::new(|_: &str| {});
    for last in ["133", "153", "154", "215"] {
        for third in 108..=111 {
            let ip = format!("185.199.{third}.{last}");
            let dialed = match tokio::time::timeout(
                Duration::from_secs(12),
                dial_one(&ip, true),
            )
            .await
            {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    println!("PROBE\t{ip}\tTLS\tERR {e}");
                    continue;
                }
                Err(_) => {
                    println!("PROBE\t{ip}\tTLS\tTIMEOUT");
                    continue;
                }
            };
            let up = match h2_from_dialed("probe", dialed, &ip, &log).await {
                Ok(u) => u,
                Err(e) => {
                    println!("PROBE\t{ip}\th2\tERR {e}");
                    continue;
                }
            };
            for (d, path) in domains {
                let req = hyper::Request::builder()
                    .method("HEAD")
                    .uri(format!("https://{d}{path}"))
                    .body(empty_body())
                    .unwrap();
                let r =
                    tokio::time::timeout(Duration::from_secs(10), h2_send(&up, &req, &None)).await;
                let s = match r {
                    Ok(Ok(resp)) => {
                        let code = resp.status().as_u16();
                        let loc = resp
                            .headers()
                            .get("location")
                            .and_then(|v| v.to_str().ok())
                            .map(|l| format!(" -> {}", &l[..l.len().min(70)]))
                            .unwrap_or_default();
                        let ty = resp
                            .headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        format!("{code} {ty}{loc}")
                    }
                    Ok(Err(e)) => format!("ERR {e}"),
                    Err(_) => "TIMEOUT".to_string(),
                };
                println!("PROBE\t{ip}\t{d}{path}\t{s}");
            }
        }
    }
}

/// 一次性探针（手动跑真网）：为 4 个无边域名实测候选 IP 与证书锚点；cargo test probe_new_hosts -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn probe_new_hosts() {
    use crate::robot::hands::dial_one;
    use crate::server::upstream::empty_body;
    use crate::robot::h2_from_dialed;
    use crate::server::upstream::h2_send;
    use std::sync::Arc;
    use std::time::Duration;

    let hosts = [
        "api.mcp.github.com",
        "githubapp.com",
        "objects-origin.githubusercontent.com",
        "viewscreen.githubusercontent.com",
    ];
    let ips = [
        "140.82.112.21",
        "140.82.112.22",
        "140.82.113.21",
        "140.82.113.22",
        "140.82.114.21",
        "140.82.114.22",
        "140.82.112.29",
        "140.82.112.30",
        "140.82.113.29",
        "140.82.113.30",
        "140.82.114.29",
        "140.82.114.30",
    ];
    let log: crate::util::LogFn = Arc::new(|_: &str| {});
    for host in hosts {
        for ip in ips {
            let dialed = match tokio::time::timeout(Duration::from_secs(8), dial_one(ip, true)).await
            {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    println!("HOSTPROBE\t{ip}\t{host}\t-\tERR {e}");
                    continue;
                }
                Err(_) => {
                    println!("HOSTPROBE\t{ip}\t{host}\t-\tTLS 超时");
                    continue;
                }
            };
            let up = match h2_from_dialed(host, dialed, ip, &log).await {
                Ok(u) => u,
                Err(e) => {
                    println!("HOSTPROBE\t{ip}\t{host}\t-\th2 ERR {e}");
                    continue;
                }
            };
            let req = hyper::Request::builder()
                .method("HEAD")
                .uri(format!("https://{host}/"))
                .body(empty_body())
                .unwrap();
            let r = tokio::time::timeout(Duration::from_secs(8), h2_send(&up, &req, &None)).await;
            let s = match r {
                Ok(Ok(resp)) => {
                    let srv = resp
                        .headers()
                        .get("server")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    format!("{} server={srv}", resp.status().as_u16())
                }
                Ok(Err(e)) => format!("ERR {e}"),
                Err(_) => "TIMEOUT".to_string(),
            };
            println!("HOSTPROBE\t{ip}\t{host}\t-\t{s}");
        }
    }
}

/// 一次性探针：同一连接（SNI=api.mcp）改发其它 :authority 看是否 421，决定池能否按 IP 复用不同 SNI 节点；cargo test probe_cross_sni_reuse -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn probe_cross_sni_reuse() {
    use crate::robot::hands::dial_one;
    use crate::server::upstream::empty_body;
    use crate::robot::h2_from_dialed;
    use crate::server::upstream::h2_send;
    use std::sync::Arc;
    use std::time::Duration;

    let ip = "140.82.112.21";
    let log: crate::util::LogFn = Arc::new(|_: &str| {});
    let dialed = dial_one(ip, true).await.expect("140.82.21 握手应成功");
    let up = h2_from_dialed("api.mcp.github.com", dialed, ip, &log)
        .await
        .expect("h2 握手");
    for host in [
        "api.mcp.github.com",
        "objects-origin.githubusercontent.com",
        "viewscreen.githubusercontent.com",
        "githubapp.com",
        "github.com",
    ] {
        let req = hyper::Request::builder()
            .method("HEAD")
            .uri(format!("https://{host}/"))
            .body(empty_body())
            .unwrap();
        let r = tokio::time::timeout(Duration::from_secs(8), h2_send(&up, &req, &None)).await;
        let s = match r {
            Ok(Ok(resp)) => resp.status().as_u16().to_string(),
            Ok(Err(e)) => format!("ERR {e}"),
            Err(_) => "TIMEOUT".to_string(),
        };
        println!("REUSE\t{ip}\tSNI=api.mcp\t{host}\t{s}");
    }
}

/// 一次性探针：验证基线节点是否服务三个域名；cargo test probe_baseline_actions -- --ignored --nocapture
#[tokio::test]
#[ignore]
async fn probe_baseline_actions() {
    use crate::robot::hands::dial_one;
    use crate::server::upstream::empty_body;
    use crate::robot::h2_from_dialed;
    use crate::server::upstream::h2_send;
    use std::sync::Arc;
    use std::time::Duration;

    let log: crate::util::LogFn = Arc::new(|_: &str| {});
    for ip in ["140.82.112.21", "140.82.113.22", "140.82.114.21"] {
        let dialed = match tokio::time::timeout(Duration::from_secs(8), dial_one(ip, true)).await {
            Ok(Ok(d)) => d,
            Ok(Err(e)) => {
                println!("BASE\t{ip}\tTLS ERR {e}");
                continue;
            }
            Err(_) => {
                println!("BASE\t{ip}\tTLS TIMEOUT");
                continue;
            }
        };
        let up = match h2_from_dialed("baseline", dialed, ip, &log).await {
            Ok(u) => u,
            Err(e) => {
                println!("BASE\t{ip}\th2 ERR {e}");
                continue;
            }
        };
        for host in [
            "api.mcp.github.com",
            "objects-origin.githubusercontent.com",
            "viewscreen.githubusercontent.com",
        ] {
            let req = hyper::Request::builder()
                .method("HEAD")
                .uri(format!("https://{host}/"))
                .body(empty_body())
                .unwrap();
            let r = tokio::time::timeout(Duration::from_secs(8), h2_send(&up, &req, &None)).await;
            let s = match r {
                Ok(Ok(resp)) => resp.status().as_u16().to_string(),
                Ok(Err(e)) => format!("ERR {e}"),
                Err(_) => "TIMEOUT".to_string(),
            };
            println!("BASE\t{ip}\t{host}\t{s}");
        }
    }
}

/// 通道自己断掉必须自己从池除名。
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn conn_end_removes_itself_from_pool() {
    use std::time::Duration;

    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());

    let ip = "9.9.9.5";

    // 内存 duplex 对拉：server 握完手即 abort，客户端读到 EOF。
    let (client_io, server_io) = tokio::io::duplex(4096);
    let mut server = tokio::spawn(async move {
        let _ = h2::server::handshake(server_io).await;
    });
    let (send, conn) = h2::client::handshake(client_io)
        .await
        .expect("client 握手");

    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let up = H2Upstream {
        ip: ip.to_string(),
        id,
        hosts: vec![ip.to_string()],
        inflight: Arc::new(AtomicU32::new(0)),
        close: std::sync::Arc::new(tokio::sync::Notify::new()),
        send: send.clone(),
    };
    assert_eq!(store_h2(up).id, id, "第一条应入库");

    spawn_conn_driver(ConnDriver {
        ip: ip.to_string(),
        id,
        conn,
        session: false,
        close: std::sync::Arc::new(tokio::sync::Notify::new()),
        log: Arc::new(|_| {}),
    });
    // 给 server 握完手的时间再 abort。
    let _ = tokio::time::timeout(Duration::from_secs(1), &mut server).await;
    server.abort();

    // 轮询到驱动任务把自己从池里摘走。
    let mut gone = false;
    for _ in 0..100 {
        if lock(conn_pool()).get(&id).is_none() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "连接结束后应把自己从池里摘除，该 IP 才能重新拨号");
    assert!(
        cached_for_host(ip).is_none(),
        "死连接不该还留在池里被复用"
    );
    assert!(lock(conn_pool()).get(&id).is_none(), "池里不该留这条僵尸");
    let _ = lock(conn_pool()).remove(&id);
}

/// get_or_build：池里有闲通道直接骑（fresh=false），不拨号。
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn get_or_build_rides_pool_channel_without_dialing() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::robot::route_store::install_seed_routes();
    // IP 须在路由表候选里，pick 才看得见。
    let ip = crate::robot::route::dial_targets("github.com")
        .expect("种子表必有 github.com 行")[0]
        .ip
        .clone();
    let mut up = mk_up(&ip).await;
    up.hosts = vec!["github.com".to_string()];
    let id = up.id;
    store_h2(up);
    let log: LogFn = Arc::new(|_| {});
    let (got, fresh) = crate::pool::get_or_build("github.com", &log)
        .await
        .expect("池里有通道应直接返回");
    assert_eq!(got.id, id, "应骑池里现成的那条");
    assert!(!fresh, "骑池不算新拨，失败记账走不罚分支");
    let _ = lock(conn_pool()).remove(&id);
}

/// 带括号排除的使用说明按完整规则匹配：未被排除的子域命中复用，被排除的子域不复用（排除项真正生效）。
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn cached_for_host_matches_bracketed_host_rule() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // 清场：只留本次这条，避免前序用例残留通道干扰断言。
    lock(conn_pool()).clear();
    crate::robot::route_store::install_seed_routes();
    let raw = crate::robot::route_store::seed_db()
        .content
        .into_iter()
        .find(|k| k.contains('('))
        .expect("种子 content 应有带括号排除的通配规则");
    let mut up = mk_up("8.8.4.4").await;
    up.hosts = vec![raw];
    let id = up.id;
    store_h2(up);

    // 未被排除的子域：复用这条通道。
    let got = cached_for_host("avatars.githubusercontent.com")
        .expect("未被排除的子域应按完整规则命中");
    assert_eq!(got.id, id, "应取到池里那条通道");

    // 被括号排除的子域：不能复用（否则排除项白写，请求会被送给不服务它的通道）。
    let blocked = cached_for_host("render.githubusercontent.com");
    assert!(blocked.is_none(), "render 在括号排除名单里，不应命中这条通道");

    let _ = lock(conn_pool()).remove(&id);
}

/// 失败记账：note_failure 一律清空游标 + 该 IP 延迟沉底（复用/新拨同等待遇）。
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn note_failure_clears_cursor_and_sinks_ip() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // 清场：游标清零、边冷却清空，断言不依赖前序状态。
    let dir = std::env::temp_dir().join("gitport_cursor_order_seed");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    crate::robot::route_store::serial_load(&dir, Vec::new(), None);
    crate::robot::route_store::install_seed_routes();
    let targets = crate::robot::route::dial_targets("github.com").expect("种子表必有 github.com");
    assert!(targets.len() >= 2, "前提：github.com 至少两个候选");
    let head = targets[0].ip.clone();
    let key = crate::robot::route::route_for("github.com")
        .expect("路由行存在")
        .key
        .clone();
    // 前提：先驻留 head 且给它非零延迟，才能验证失败后是被清空而非填下一个。
    crate::pool::cursor_note("github.com", &head, true);
    crate::robot::route::set_latency(&head, 500);
    let up = mk_up(&head).await;
    // 复用腿的失败也必须作废——这是本次改动的核心。
    crate::pool::note_failure("github.com", &up.ip, Some(up.id)).await;
    assert_eq!(
        crate::robot::hands::cursor_of(&key).as_deref(),
        Some(""),
        "失败后游标应清空（空串），下次按延迟重选"
    );
    let latency = crate::robot::route::dial_targets("github.com")
        .unwrap()
        .into_iter()
        .find(|n| n.ip == head)
        .unwrap()
        .latency;
    assert_eq!(latency, 0, "失败 IP 延迟应清 0 沉底");
    let _ = lock(conn_pool()).remove(&up.id);
}

// 无看护保活任务：连接死亡由请求结果发现。
