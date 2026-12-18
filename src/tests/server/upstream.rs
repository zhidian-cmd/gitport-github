use super::*;
use crate::server::upstream::full_body;
use hyper_util::rt::{TokioExecutor, TokioIo};

/// gzip;q=0 是明确拒绝。
#[test]
fn accepts_gzip_respects_explicit_reject() {
    let mk = |ae: &str| {
        hyper::Request::builder()
            .header("accept-encoding", ae)
            .body(())
            .unwrap()
    };
    assert!(accepts_gzip(&mk("gzip, deflate")));
    assert!(accepts_gzip(&mk("GZIP")));
    assert!(accepts_gzip(&mk("br, gzip;q=1")));
    assert!(!accepts_gzip(&mk("gzip;q=0")));
    assert!(!accepts_gzip(&mk("br")));
    // 分号/等号两侧空白合法(HTTP OWS)，仍算明确拒绝。
    assert!(!accepts_gzip(&mk("gzip; q=0")));
    assert!(!accepts_gzip(&mk("gzip ; q=0")));
    assert!(!accepts_gzip(&mk("br, gzip;q=0")));
}

/// br 同款 q 值解析：接受/拒绝矩阵与 gzip 一致。
#[test]
fn accepts_brotli_respects_explicit_reject() {
    let mk = |ae: &str| {
        hyper::Request::builder()
            .header("accept-encoding", ae)
            .body(())
            .unwrap()
    };
    assert!(accepts_brotli(&mk("br, gzip")));
    assert!(accepts_brotli(&mk("BR")));
    assert!(accepts_brotli(&mk("gzip;q=1, br")));
    assert!(!accepts_brotli(&mk("br;q=0")));
    assert!(!accepts_brotli(&mk("gzip")));
    // 分号/等号两侧空白合法(HTTP OWS)，仍算明确拒绝。
    assert!(!accepts_brotli(&mk("br; q=0")));
    assert!(!accepts_brotli(&mk("br ; q=0")));
    assert!(!accepts_brotli(&mk("gzip, br;q=0")));
}

/// zstd/deflate 同款 q 值解析：接受/拒绝矩阵与 gzip/br 一致。
#[test]
fn accepts_zstd_and_deflate_respect_explicit_reject() {
    let mk = |ae: &str| {
        hyper::Request::builder()
            .header("accept-encoding", ae)
            .body(())
            .unwrap()
    };
    assert!(accepts_zstd(&mk("gzip, deflate, br, zstd")));
    assert!(accepts_zstd(&mk("ZSTD")));
    assert!(!accepts_zstd(&mk("gzip, deflate, br")));
    assert!(!accepts_zstd(&mk("zstd;q=0")));
    assert!(!accepts_zstd(&mk("zstd ; q=0")));
    assert!(accepts_deflate(&mk("gzip, deflate")));
    assert!(accepts_deflate(&mk("DEFLATE")));
    assert!(!accepts_deflate(&mk("gzip, br")));
    assert!(!accepts_deflate(&mk("deflate;q=0")));
    assert!(!accepts_deflate(&mk("deflate ; q=0")));
}

/// 上行泵（git push 请求体）：2MB 体须一字节不差送达。
#[tokio::test]
async fn h2_body_pump_delivers_every_byte() {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    // 假上游：h2 服务端，收满请求体后把字节数写回响应体。
    let srv = tokio::spawn(async move {
        let (sock, _) = ln.accept().await.unwrap();
        let svc =
            hyper::service::service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                let n = req
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes().len())
                    .unwrap_or(0);
                Ok::<_, std::convert::Infallible>(hyper::Response::new(full_body(Bytes::from(
                    n.to_string(),
                ))))
            });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(sock), svc)
            .await;
    });

    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (send, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut send = send.ready().await.unwrap();
    let head = http::Request::builder()
        .method("POST")
        .uri("https://example.test/upload")
        .body(())
        .unwrap();
    let (resp_fut, stream) = send.send_request(head, false).unwrap();

    let len = 2 * 1024 * 1024;
    let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let body = full_body(Bytes::from(payload));
    let log: LogFn = Arc::new(|_: &str| {});
    let pump = h2_spawn_pump(stream, body, log);

    let resp = tokio::time::timeout(std::time::Duration::from_secs(10), resp_fut)
        .await
        .expect("10s 内上游没收到完整请求体（泵卡住了）")
        .unwrap();
    let mut recv = resp.into_body();
    let mut echoed = Vec::new();
    while let Some(chunk) = recv.data().await {
        echoed.extend_from_slice(&chunk.unwrap());
    }
    pump.await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&echoed),
        len.to_string(),
        "上游收到的字节数应与发送量一致"
    );
    srv.abort();
}

#[test]
fn forced_encoding_prefers_full_negotiation() {
    let req = hyper::Request::builder()
        .uri("https://github.com/a")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .body(())
        .unwrap();
    let out = upstream_request(&req, "github.com").unwrap();
    assert_eq!(
        out.headers().get("accept-encoding").unwrap(),
        "br, zstd, gzip, deflate",
        "全能力客户端强制四档：服务器按自身能力选，不吃 br/zstd 时自动落 gzip"
    );

    let req_gz = hyper::Request::builder()
        .uri("https://github.com/a")
        .header("accept-encoding", "gzip, deflate")
        .body(())
        .unwrap();
    let out_gz = upstream_request(&req_gz, "github.com").unwrap();
    assert_eq!(
        out_gz.headers().get("accept-encoding").unwrap(),
        "gzip, deflate",
        "只收 gzip/deflate 的客户端发这两档"
    );

    let req2 = hyper::Request::builder()
        .uri("https://github.com/a")
        .body(())
        .unwrap();
    let out2 = upstream_request(&req2, "github.com").unwrap();
    assert!(
        out2.headers().get("accept-encoding").is_none(),
        "未声明的客户端应回身份编码"
    );

    let req3 = hyper::Request::builder()
        .uri("https://raw.githubusercontent.com/a")
        .body(())
        .unwrap();
    let out3 = upstream_request(&req3, "raw.githubusercontent.com").unwrap();
    assert!(
        out3.headers().get("accept-encoding").is_none(),
        "非嗅探 host 不添加"
    );
}

/// 纯 CDN 域剥凭据：githubassets/github.io 全剥；githubusercontent 家族保留。
#[test]
fn credentials_stripped_only_on_pure_cdn_hosts() {
    assert!(strip_credentials("github.githubassets.com"));
    assert!(strip_credentials("githubassets.com"));
    assert!(strip_credentials("foo.github.io"));
    assert!(strip_credentials("github.io"));
    assert!(!strip_credentials("raw.githubusercontent.com"), "私有 raw 靠 Cookie");
    assert!(!strip_credentials("avatars.githubusercontent.com"));
    assert!(!strip_credentials("codeload.github.com"), "私有压缩包靠 Cookie");
    assert!(!strip_credentials("github.com"), "会话域更不能剥");
}


/// 观察判定：只有发过 br 才有结论；回的编码必须在发出去的清单里。
#[test]
fn infer_encoding_only_when_br_offered() {
    use crate::settings::Encoding;
    // 发过全档 → 按实际响应头判，四档都能记。
    assert_eq!(
        infer_encoding(Some("br, zstd, gzip, deflate"), Some("br")),
        Some(Encoding::Br)
    );
    assert_eq!(
        infer_encoding(Some("br, zstd, gzip, deflate"), Some("zstd")),
        Some(Encoding::Zstd)
    );
    assert_eq!(
        infer_encoding(Some("br, zstd, gzip, deflate"), Some("gzip")),
        Some(Encoding::Gzip)
    );
    assert_eq!(
        infer_encoding(Some("br, zstd, gzip, deflate"), Some("deflate")),
        Some(Encoding::Deflate)
    );
    assert_eq!(
        infer_encoding(Some("br, zstd, gzip, deflate"), None),
        Some(Encoding::None),
        "发过 br 却回明文 = 上游不压缩"
    );
    assert_eq!(
        infer_encoding(Some("br, zstd, gzip, deflate"), Some("identity")),
        Some(Encoding::None),
        "显式 identity = 上游不压缩"
    );
    // 回了清单外的编码（上游违反协商）→ 不下结论、不记表。
    assert_eq!(infer_encoding(Some("br, gzip"), Some("zstd")), None);
    // 只发 gzip / 没发 → 无结论，不记表（不能据此断定不支持 br）。
    assert_eq!(infer_encoding(Some("gzip"), Some("gzip")), None);
    assert_eq!(infer_encoding(None, Some("br")), None);
}

/// upstream_request 按域名压缩标记申请：主站未测=全发四档；标记档位单发。
#[test]
fn upstream_request_uses_encoding_mark() {
    let _g = crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::settings::clear_encoding_table();
    let req = hyper::Request::builder()
        .uri("https://githubassets.example/a.js")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .body(())
        .unwrap();
    // 未记录（Any）+ 客户端四档全收 → 全发。
    let out = upstream_request(&req, "githubassets.example").unwrap();
    assert_eq!(
        out.headers().get("accept-encoding").unwrap(),
        "br, zstd, gzip, deflate"
    );
    // 标记 gzip → 单发 gzip（客户端支持）。
    crate::settings::set_encoding_for_test("githubassets.example", "gzip");
    let out = upstream_request(&req, "githubassets.example").unwrap();
    assert_eq!(out.headers().get("accept-encoding").unwrap(), "gzip");
    // 标记 zstd → 单发 zstd（客户端支持）。
    crate::settings::set_encoding_for_test("githubassets.example", "zstd");
    let out = upstream_request(&req, "githubassets.example").unwrap();
    assert_eq!(out.headers().get("accept-encoding").unwrap(), "zstd");
    // 标记 br 但客户端只收 gzip → 不硬塞 br，交集为空 → 不写头。
    crate::settings::set_encoding_for_test("githubassets.example", "br");
    let req_gz = hyper::Request::builder()
        .uri("https://githubassets.example/a.js")
        .header("accept-encoding", "gzip")
        .body(())
        .unwrap();
    let out = upstream_request(&req_gz, "githubassets.example").unwrap();
    assert!(out.headers().get("accept-encoding").is_none());
    crate::settings::clear_encoding_table();
}
