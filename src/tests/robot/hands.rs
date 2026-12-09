use super::*;
use boring::pkey::PKey;
use boring::ssl::SslAcceptor;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
fn tmp_seq() -> usize {
    TMP_SEQ.fetch_add(1, Ordering::SeqCst)
}

#[test]
fn merge_addrs_dedupes_and_filters_bogon() {
    let p = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    // 顺序=来源先后：系统 DNS 的先来先占，后续来源只补新面。
    let out = merge_addrs(vec![
        vec![p("104.16.1.1"), p("104.16.1.2")],
        vec![p("104.16.1.1"), p("10.0.0.5"), p("104.16.1.3")],
        vec![p("104.16.1.1")],
    ]);
    assert_eq!(
        out,
        vec![p("104.16.1.1"), p("104.16.1.2"), p("104.16.1.3")],
        "去重 + 内网/保留地址拒收"
    );
    assert!(merge_addrs(vec![]).is_empty(), "全灭返回空");
}

#[test]
fn parse_doh_json_extracts_a_records() {
    // 只取 type==1 的 A 记录；AAAA/畸形条目忽略；无 Answer = 空。
    let body = br#"{"Status":0,"Answer":[
        {"name":"a.com","type":28,"data":"::1"},
        {"name":"a.com","type":1,"data":"1.2.3.4"},
        {"name":"a.com","type":1,"data":"not-an-ip"}]}"#;
    let out = parse_doh_json(body).unwrap();
    assert_eq!(out, vec!["1.2.3.4".parse::<std::net::IpAddr>().unwrap()]);
    assert!(parse_doh_json(br#"{"Status":2}"#).unwrap().is_empty());
}

const OFFICIAL_HOST: &str = "foobar.com";

pub(crate) fn boring_test_dir() -> Option<std::path::PathBuf> {
    if let Ok(d) = std::env::var("BORING_TEST_DIR") {
        let p = std::path::PathBuf::from(d);
        return (p.join("cert.pem").exists()).then_some(p);
    }
    let home = std::env::var("CARGO_HOME")
        .or_else(|_| std::env::var("USERPROFILE").map(|h| format!("{h}\\.cargo")))
        .or_else(|_| std::env::var("HOME").map(|h| format!("{h}/.cargo")))
        .ok()?;
    let src = std::path::Path::new(&home).join("registry").join("src");
    for pair in std::fs::read_dir(src).ok()?.flatten() {
        for ver in std::fs::read_dir(pair.path()).ok()?.flatten() {
            if ver.file_name().to_string_lossy().starts_with("boring-") {
                let test = ver.path().join("test");
                if test.join("cert.pem").exists() {
                    return Some(test);
                }
            }
        }
    }
    None
}

/// boring 自带测试证书（证书链 PEM, 私钥 PEM）；MITM 下载门的本机假上游也在用。
pub(crate) fn official_material() -> Option<(String, String)> {
    let dir = boring_test_dir()?;
    let cert = std::fs::read_to_string(dir.join("cert.pem")).ok()?;
    let root = std::fs::read_to_string(dir.join("root-ca.pem")).ok()?;
    let key = std::fs::read_to_string(dir.join("key.pem")).ok()?;
    Some((format!("{cert}{root}"), key))
}

fn acceptor_for(chain_pem: &str, key_pem: &str) -> SslAcceptor {
    let dir = std::env::temp_dir();
    let chain_path = dir.join(format!(
        "gitport_test_chain_{}_{}.pem",
        std::process::id(),
        tmp_seq()
    ));
    std::fs::write(&chain_path, chain_pem).unwrap();
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    b.set_certificate_chain_file(&chain_path).unwrap();
    b.set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
        .unwrap();
    b.set_alpn_select_callback(|_, _| Ok(b"h2")); // 就地修改，返回 ()
    b.build()
}

#[derive(Debug, PartialEq)]
struct ClientHelloObs {
    sni: Option<String>,
    grease: bool,
}

fn analyze(buf: &[u8]) -> ClientHelloObs {
    let text = String::from_utf8_lossy(buf);
    let mut sni = None;
    for d in ["github.com", "baidu.com", OFFICIAL_HOST] {
        if text.contains(d) {
            sni = Some(d.to_string());
            break;
        }
    }
    let mut grease = false;
    for i in 0..buf.len().saturating_sub(1) {
        let v = u16::from_be_bytes([buf[i], buf[i + 1]]);
        if v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff) {
            grease = true;
            break;
        }
    }
    ClientHelloObs { sni, grease }
}

async fn handshake_probe(
    _host: &str,
    material: &(String, String),
) -> std::io::Result<ClientHelloObs> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (chain_pem, key_pem) = material.clone();
    let server: tokio::task::JoinHandle<std::io::Result<Option<ClientHelloObs>>> =
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await?;
            let mut buf = [0u8; 4096];
            let n = tcp.peek(&mut buf).await?;
            let obs = analyze(&buf[..n]);
            let acceptor = acceptor_for(&chain_pem, &key_pem);
            match tokio_boring::accept(&acceptor, tcp).await {
                Ok(mut stream) => {
                    stream.write_all(b"pong").await?;
                    Ok(Some(obs))
                }
                Err(e) => {
                    eprintln!("服务端 accept 失败: {e}");
                    Ok(None)
                }
            }
        });
    let tcp = TcpStream::connect(addr).await?;
    let ssl = client_ssl()?;
    let mut tls = tokio_boring::SslStreamBuilder::new(ssl, tcp)
        .connect()
        .await
        .map_err(|e| {
            let detail = format!("客户端握手失败: {e}");
            eprintln!("{detail}");
            io_err(detail)
        })?;
    let mut out = [0u8; 4];
    tls.read_exact(&mut out).await?;
    assert_eq!(&out, b"pong");
    let obs = server.await.map_err(|e| io_err(e.to_string()))??;
    obs.ok_or_else(|| io_err("服务端握手失败".into()))
}

#[tokio::test]
async fn no_sni_dial_has_grease() {
    let Some(material) = official_material() else {
        eprintln!("跳过: 未找到 boring 测试证书目录(编译过 boring 后重试, 或设 BORING_TEST_DIR)");
        return;
    };
    let obs = handshake_probe(OFFICIAL_HOST, &material).await.unwrap();
    assert_eq!(obs.sni, None, "默认拨号不发 SNI");
    assert!(obs.grease, "Chrome 指纹(GREASE)应存在: {obs:?}");
}

/// 会话恢复：首拨存 ticket、二拨注入必须命中；域名拨号时 set_hostname 供缓存分键，acceptor 复用同一个。
#[tokio::test]
async fn session_resumed_on_second_dial() {
    let Some(material) = official_material() else {
        eprintln!("跳过: 未找到 boring 测试证书目录(编译过 boring 后重试, 或设 BORING_TEST_DIR)");
        return;
    };
    let (chain_pem, key_pem) = material;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = acceptor_for(&chain_pem, &key_pem);
    let server = tokio::spawn(async move {
        let mut reused = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = tokio_boring::accept(&acceptor, tcp).await.unwrap();
            reused.push(s.ssl().session_reused());
            s.write_all(b"pong").await.unwrap();
        }
        reused
    });

    let sni = "sess-resume-test"; // 独立缓存键
    let first = {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut ssl = client_ssl().unwrap();
        ssl.set_hostname(sni).unwrap(); // 域名拨号语义：SNI 供 session 缓存分键
        let mut tls = tokio_boring::SslStreamBuilder::new(ssl, tcp)
            .connect()
            .await
            .unwrap();
        let mut pong = [0u8; 4];
        tls.read_exact(&mut pong).await.unwrap(); // 读应用数据顺带解析 NewSessionTicket → 入缓存
        tls
    };
    assert!(
        !first.ssl().session_reused(),
        "首拨没有缓存可注入，必须是完整握手"
    );
    assert!(
        session_cache().lock().unwrap().contains_key(sni),
        "NewSessionTicket 回调应已把 ticket 写入缓存"
    );

    let second = {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut ssl = client_ssl().unwrap();
        ssl.set_hostname(sni).unwrap(); // 域名拨号语义：SNI 供 session 缓存分键
        apply_cached_session(&mut ssl, sni);
        let mut tls = tokio_boring::SslStreamBuilder::new(ssl, tcp)
            .connect()
            .await
            .unwrap();
        let mut pong = [0u8; 4];
        tls.read_exact(&mut pong).await.unwrap();
        tls
    };
    assert!(
        second.ssl().session_reused(),
        "第二次拨号注入 ticket 后应走 PSK 恢复"
    );
    assert_eq!(server.await.unwrap(), [false, true], "服务端视角同判定");
}

