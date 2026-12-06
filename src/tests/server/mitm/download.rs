//! download 门判定纯逻辑测试（镜像竞速直通版，不碰网络）
//! + 首片竞速被掐不作废（本机 BoringSSL 假上游，无真网）。
use super::*;
use crate::server::mitm::switchboard::wants;
use crate::server::protocol::{self, BoxBody};
use bytes::Bytes;
use http_body_util::BodyExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 总机资格判定：GET + 认得的 Range 才归门；无 Range / HEAD / 畸形 /
/// 多段 / 后缀 Range 一律不归（交总机原样转发）。
#[test]
fn gate_wants_get_with_parseable_range() {
    let mk = |method: http::Method, range: Option<&str>| {
        let mut b = hyper::Request::builder()
            .method(method)
            .uri("https://github.com/o/r/releases/download/v1/a.zip");
        if let Some(r) = range {
            b = b.header("range", r);
        }
        b.body(protocol::empty_body()).unwrap()
    };
    // 有界 / 开放区间：归门。
    assert!(wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=0-99")).headers()
    ));
    assert!(wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=100-")).headers()
    ));
    // 无 Range（浏览器整拉）：不归门，走总机普通通道。
    assert!(!wants(&http::Method::GET, mk(http::Method::GET, None).headers()));
    // HEAD 不归门。
    assert!(!wants(
        &http::Method::HEAD,
        mk(http::Method::HEAD, Some("bytes=0-9")).headers()
    ));
    // 后缀 / 多段 / 畸形 Range：不归门。
    assert!(!wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=-500")).headers()
    ));
    assert!(!wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("bytes=0-9,20-29")).headers()
    ));
    assert!(!wants(
        &http::Method::GET,
        mk(http::Method::GET, Some("garbage")).headers()
    ));
}

/// release 路径形状判定（镜像链归属在用，不该放太松）。
#[test]
fn release_download_path_shape_not_too_loose() {
    use crate::server::mitm::download::mirror::is_release_asset_path;
    assert!(is_release_asset_path(
        "github.com",
        "/cli/cli/releases/download/v2.0.0/gh.zip"
    ));
    assert!(is_release_asset_path(
        "github.com",
        "/cli/cli/releases/latest/download/gh.exe"
    ));
    assert!(!is_release_asset_path("github.com", "/o/r/releases"));
    assert!(!is_release_asset_path("github.com", "/o/r/releases/tag/v1"));
    assert!(!is_release_asset_path(
        "api.github.com",
        "/repos/o/r/releases/assets/1"
    ));
}

/* ---- 本机 BoringSSL h1.1 假上游：直连腿真能拨通、真能收发 ---- */

/// 假上游收到的请求数：第 1 个请求扣住响应头，之后立即应答。
static HITS: AtomicUsize = AtomicUsize::new(0);

/// 测完把拨号端口复位（断言失败也不污染别的用例）。
struct ResetDialPort;
impl Drop for ResetDialPort {
    fn drop(&mut self) {
        crate::robot::hands::set_dial_port(0);
    }
}

fn h1_acceptor(chain_pem: &str, key_pem: &str) -> boring::ssl::SslAcceptor {
    let path = std::env::temp_dir().join(format!("gitport_test_dl_chain_{}.pem", std::process::id()));
    std::fs::write(&path, chain_pem).unwrap();
    let mut b =
        boring::ssl::SslAcceptor::mozilla_intermediate_v5(boring::ssl::SslMethod::tls()).unwrap();
    b.set_certificate_chain_file(&path).unwrap();
    b.set_private_key(&boring::pkey::PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
        .unwrap();
    // 不选 ALPN：直连腿只报价 http/1.1，对端不选即空，照常放行。
    b.build()
}

/// 假资产应答：256KB，带 Content-Range（直连腿校验 206 起点用）。
fn asset_response() -> hyper::Response<BoxBody> {
    const N: usize = 256 * 1024;
    hyper::Response::builder()
        .status(http::StatusCode::PARTIAL_CONTENT)
        .header("content-range", format!("bytes 0-{}/{N}", N - 1))
        .header(http::header::CONTENT_LENGTH, N as u64)
        .body(protocol::full_body(Bytes::from(vec![7u8; N])))
        .unwrap()
}

/// 起一个本机 h1.1 假上游：每条连接各起一个 hyper h1 服务，对 Range 请求回 206。
/// 第 1 个请求扣住响应头 3 秒（调用方趁这段窗口掐断，模拟"首片处理到一半被取消"）。
/// 在 `bind:port` 上监听（port = 0 随机），返回实际端口；找不到 boring 测试证书 = None，调用方跳过。
async fn spawn_fake_upstream(bind: &str, port: u16) -> Option<u16> {
    let (chain_pem, key_pem) = crate::robot::hands::tests::official_material()?;
    let ln = tokio::net::TcpListener::bind((bind, port)).await.ok()?;
    let port = ln.local_addr().ok()?.port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = ln.accept().await else { return };
            let (chain_pem, key_pem) = (chain_pem.clone(), key_pem.clone());
            tokio::spawn(async move {
                let acceptor = h1_acceptor(&chain_pem, &key_pem);
                let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else { return };
                let svc = hyper::service::service_fn(|_: hyper::Request<hyper::body::Incoming>| async {
                    if HITS.fetch_add(1, Ordering::SeqCst) == 0 {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    Ok::<_, std::convert::Infallible>(asset_response())
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    Some(port)
}

/// 日志探针：收下日志行供断言。
fn log_spy() -> (crate::util::LogFn, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    (
        Arc::new(move |m: &str| sink.lock().unwrap().push(m.to_string())),
        lines,
    )
}

/// 本机 duplex 对拉 h1.1 握手造一条真通道（架里登记用，不发请求）；须在 runtime 内调用。
async fn fake_up() -> crate::server::upstream::H1Upstream {
    let (client_io, server_io) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let svc = hyper::service::service_fn(|_: hyper::Request<hyper::body::Incoming>| async {
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .body(protocol::empty_body())
                    .unwrap(),
            )
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_io), svc)
            .await;
    });
    let (send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client_io))
        .await
        .expect("duplex h1 握手");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    crate::server::upstream::H1Upstream {
        close: std::sync::Arc::new(tokio::sync::Notify::new()),
        send,
    }
}

/// 在途记账：片头一到就记满片长，边交边减，读完收工归零——
/// 调度算忙碌通道的 ECT 靠它（此前只有排队的片才记，交付从不减）。
#[tokio::test]
async fn inflight_tracks_undelivered_slice_bytes() {
    let key = format!("https://inflight.test/a-{}", std::process::id());
    let ch = super::rack::new_channel(None, "127.0.0.9".into(), fake_up().await, None);
    let id = ch.id;
    assert!(super::rack::register_busy(&key, &ch));
    let row = || {
        super::rack::candidates(&key, &["直连"])
            .into_iter()
            .find(|c| c.chan_id == Some(id))
    };
    let out = hyper::Request::builder()
        .method(http::Method::GET)
        .uri("https://inflight.test/a")
        .header("range", "bytes=0-9999")
        .body(protocol::empty_body())
        .unwrap();
    // 三帧体：1000 + 2000 + 7000；总长报 20000，这片盖不满，读完是归架不是收尸。
    let frames = [1000usize, 2000, 7000].map(|n| {
        Ok::<_, std::io::Error>(hyper::body::Frame::data(Bytes::from(vec![0u8; n])))
    });
    let resp = hyper::Response::builder()
        .status(http::StatusCode::PARTIAL_CONTENT)
        .header("content-range", "bytes 0-9999/20000")
        .header(http::header::CONTENT_LENGTH, 10000u64)
        .body(BoxBody::new(http_body_util::StreamBody::new(
            futures_util::stream::iter(frames),
        )))
        .unwrap();
    let (log, _lines) = log_spy();
    let mut body = super::wrap_counted(
        resp,
        ch,
        &key,
        &out,
        "inflight.test",
        &log,
        "inflight.test",
        "/a",
    )
    .into_body();

    let r = row().expect("忙碌行在架");
    assert!(r.busy && r.inflight == 10000, "头到了：整片在途，实际 busy={} inflight={}", r.busy, r.inflight);
    assert_eq!(
        body.frame().await.unwrap().unwrap().data_ref().unwrap().len(),
        1000
    );
    assert_eq!(row().unwrap().inflight, 9000, "交多少减多少");
    body.frame().await.unwrap().unwrap();
    assert_eq!(row().unwrap().inflight, 7000);
    while body.frame().await.is_some() {}
    let r = row().expect("读完归架，行还在");
    assert!(!r.busy && r.inflight == 0, "收工在途清零，实际 busy={} inflight={}", r.busy, r.inflight);
}

/// 竞速被掐不作废：首片处理到一半被客户端取消（登记了、队建了，但没赛完），
/// 同一地址的下一个请求照样重赛、按实测选赢家——而不是掉进后续片调度、
/// 手里零测速数据只能按列表顺序选来源。
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn cancelled_first_slice_still_races_on_next_request() {
    let _guard = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(port) = spawn_fake_upstream("127.0.0.1", 0).await else {
        eprintln!("跳过: 未找到 boring 测试证书目录(编译过 boring 后重试, 或设 BORING_TEST_DIR)");
        return;
    };
    let _reset = ResetDialPort;
    crate::robot::hands::set_dial_port(port);
    // 路由表只留假上游那一个节点（装表顺手清空死亡退避与游标）。
    let dir = std::env::temp_dir().join(format!("gitport_test_dl_cancel_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(
        dir.join("routes.json"),
        r#"{"ips":[{"ip":"127.0.0.1","hosts":["dl-cancel.test"]}],"routes":{}}"#,
    )
    .unwrap();
    crate::pool::serial_load(&dir, Vec::new(), None);

    let host = "dl-cancel.test";
    let mk_req = || {
        hyper::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://{host}/asset.bin"))
            .header("range", "bytes=0-")
            .body(protocol::empty_body())
            .unwrap()
    };
    let info = crate::server::mitm::UpstreamInfo::default();
    let (log, _lines) = log_spy();

    // 第一个请求：上游收到首片 = 队伍建完、竞速进行中（响应头被扣 3 秒）——这时掐断。
    let first = tokio::spawn({
        let (log, out, info) = (log.clone(), mk_req(), info.clone());
        async move { super::enter(&log, &out, "dl-cancel.test", &info).await }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while HITS.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("假上游应在 5 秒内收到首片请求");
    first.abort();
    // 让出执行权：被掐的请求此刻真正被丢弃（锁释放、竞速腿收摊）。
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 同一地址再来一个请求：必须重赛、按实测选赢家。
    let (log2, lines2) = log_spy();
    let resp = super::enter(&log2, &mk_req(), "dl-cancel.test", &info)
        .await
        .expect("第二个请求必须拿到响应");
    let got = resp.into_body().collect().await.expect("体要能读完");
    assert_eq!(got.to_bytes().len(), 256 * 1024, "赢家攒的字节 + 续流 = 整片");
    let lines2 = lines2.lock().unwrap().clone();
    assert!(
        lines2.iter().any(|l| l.contains("竞速赢家")),
        "被掐后应重赛选赢家，实际日志: {lines2:?}"
    );
    assert!(
        !lines2.iter().any(|l| l.contains("上场")),
        "零测速数据不该进后续片调度，实际日志: {lines2:?}"
    );
}

/// 直连腿并发拨：候选里排表头的 IP 握手装死、垫后的活着——先连上的胜出，
/// 不再为表头那个死 IP 白等一次握手超时（1.35s）后判"全灭"。
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn direct_leg_races_all_candidates_first_success_wins() {
    let _guard = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // 装死的排表头（127.0.0.1）：只收连接不应答，握手要等满 TLS 超时才失败。
    let Ok(stall) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        eprintln!("跳过: 回环端口绑不上");
        return;
    };
    let port = stall.local_addr().unwrap().port();
    // 活着的垫后（127.0.0.2）：同端口的真 h1.1 假上游；绑不了 127.0.0.2 的机器跳过。
    let Some(_) = spawn_fake_upstream("127.0.0.2", port).await else {
        eprintln!("跳过: 本机绑不了 127.0.0.2(回环 /8 行为不同) 或未找到 boring 测试证书目录");
        return;
    };
    let _reset = ResetDialPort;
    crate::robot::hands::set_dial_port(port);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = stall.accept().await {
            // 攥住连接不撒手：对端握手一直等到超时。
            tokio::spawn(async move {
                let _held = tcp;
                std::future::pending::<()>().await;
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("gitport_test_dl_race_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(
        dir.join("routes.json"),
        r#"{"ips":[{"ip":"127.0.0.1","hosts":["dl-race.test"]},{"ip":"127.0.0.2","hosts":["dl-race.test"]}],"routes":{}}"#,
    )
    .unwrap();
    crate::pool::serial_load(&dir, Vec::new(), None);
    assert_eq!(
        crate::pool::route::dial_targets("dl-race.test").unwrap().len(),
        2,
        "前提：两个候选都在表内"
    );

    let (log, lines) = log_spy();
    let t0 = std::time::Instant::now();
    let got = super::legs::direct_h1_rally(
        "https://dl-race.test/asset.bin",
        "dl-race.test",
        1,
        Duration::from_secs(5),
        &log,
    )
    .await;
    let elapsed = t0.elapsed();
    let lines = lines.lock().unwrap().clone();
    assert_eq!(
        got.len(),
        1,
        "活着的那条候选应拨出一条通道，实际 {} 条，日志: {lines:?}",
        got.len()
    );
    assert_eq!(got[0].ip, "127.0.0.2", "先连上的胜出，不该轮到表头装死的那条");
    assert!(
        elapsed < Duration::from_millis(1200),
        "不该陪装死候选等握手超时(1.35s)，实际耗时 {elapsed:?}"
    );
}
