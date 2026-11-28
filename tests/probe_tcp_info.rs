//! 独立探针（手动运行）：用 WSAIoctl(SIO_TCP_INFO) 从内核直接索要 TCP 指标，
//! 验证 (BytesInFlight / RTT) ≈ 应用层实测速度。
//!
//! 运行：cargo test --test probe_tcp_info -- --ignored --nocapture
//! 带 #[ignore]，不参与主项目 `cargo test`。
#![cfg(windows)]

use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};

use boring::ssl::{Ssl, SslContextBuilder, SslMethod, SslVerifyMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows::Win32::Networking::WinSock::{
    SIO_TCP_INFO, SOCKET, TCP_INFO_v0, WSAIoctl, WSAGetLastError,
};

const HOST: &str = "gh-proxy.com";
const URL_PATH: &str =
    "/https://github.com/rustdesk/rustdesk/releases/download/1.2.3/rustdesk-1.2.3-x86_64.exe";
/// 采样周期（轨道 B）。
const SAMPLE_MS: u64 = 500;
/// 轨道 A 单次读取块大小。
const READ_CHUNK: usize = 64 * 1024;
/// MB/s 的 MB 口径（1024²）。与日志里的速度列一致，方便和 BytesInFlight/RTT 对照。
const MIB: f64 = 1024.0 * 1024.0;

#[derive(Debug, Clone, Copy)]
pub struct TcpMetrics {
    pub rtt_ms: u32,
    pub bytes_in_flight: u64,
    pub cwnd: u32,
}

/// 读一次内核 TCP 指标。SIO_TCP_INFO 的入参是"请求的结构体版本号"（DWORD，
/// 目前只有 v0 有效），出参填 `TCP_INFO_v0`；失败取 WSAGetLastError 原样带回。
pub fn get_tcp_metrics<S: AsRawSocket>(stream: &S) -> Result<TcpMetrics, String> {
    let sock = SOCKET(stream.as_raw_socket() as usize);
    let version: u32 = 0;
    let mut info = TCP_INFO_v0::default();
    let mut returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            sock,
            SIO_TCP_INFO,
            Some((&version as *const u32).cast()),
            std::mem::size_of::<u32>() as u32,
            Some((&mut info as *mut TCP_INFO_v0).cast()),
            std::mem::size_of::<TCP_INFO_v0>() as u32,
            &mut returned,
            None,
            None,
        )
    };
    if rc != 0 {
        let code = unsafe { WSAGetLastError() }.0;
        return Err(format!(
            "WSAIoctl(SIO_TCP_INFO) 失败：WSAError={code}，回填字节数={returned}"
        ));
    }
    Ok(TcpMetrics {
        rtt_ms: info.RttUs / 1000,
        bytes_in_flight: info.BytesInFlight as u64,
        cwnd: info.Cwnd,
    })
}

#[tokio::test]
#[ignore = "独立探针，手动运行"]
async fn probe_tcp_info() -> Result<(), String> {
    let tcp = tokio::net::TcpStream::connect((HOST, 443u16))
        .await
        .map_err(|e| format!("TCP 建连失败 {HOST}:443：{e}"))?;

    // 独立上下文：不设 ALPN（否则可能协商成 h2，手搓的 HTTP/1.1 就白写了）。
    let mut ctx = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| format!("SslContextBuilder 初始化失败：{e}"))?;
    ctx.set_verify(SslVerifyMode::NONE);
    let ctx = ctx.build();

    let mut ssl = Ssl::new(&ctx).map_err(|e| format!("Ssl::new 失败：{e}"))?;
    ssl.set_hostname(HOST)
        .map_err(|e| format!("SNI 设置失败：{e}"))?;

    let mut tls = tokio_boring::SslStreamBuilder::new(ssl, tcp)
        .connect()
        .await
        .map_err(|e| format!("TLS 握手失败：{e}"))?;

    let req = format!(
        "GET {URL_PATH} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送请求失败：{e}"))?;
    tls.flush().await.map_err(|e| format!("flush 失败：{e}"))?;

    println!("[开始] GET https://{HOST}{URL_PATH}");

    let started = Instant::now();
    let mut buf = vec![0u8; READ_CHUNK];
    let mut total: u64 = 0;
    let mut tick_bytes: u64 = 0;
    let mut tick_at = Instant::now();
    let mut ticker = tokio::time::interval(Duration::from_millis(SAMPLE_MS));
    // interval 的首拍立即就绪；先吃掉，让第一次采样落在 +500ms。
    ticker.tick().await;

    loop {
        tokio::select! {
            // 轨道 A：应用层接收（读实现是单次非阻塞调用，取消不丢字节）。
            read = tls.read(&mut buf) => {
                let n = read.map_err(|e| format!("读取失败：{e}"))?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                tick_bytes += n as u64;
            }
            // 轨道 B：每 500ms 结算一次应用层速度，并向内核索要 TCP 指标。
            _ = ticker.tick() => {
                let now = Instant::now();
                let el = now.duration_since(tick_at).as_secs_f64();
                let speed = if el > 0.0 { tick_bytes as f64 / el / MIB } else { 0.0 };
                tick_bytes = 0;
                tick_at = now;
                let m = get_tcp_metrics(tls.get_ref())?;
                println!(
                    "[耗时 {}s] 应用层: {speed:.2} MB/s | 在途字节: {} | RTT: {}ms | 窗口: {}",
                    started.elapsed().as_secs(),
                    m.bytes_in_flight,
                    m.rtt_ms,
                    m.cwnd
                );
            }
        }
    }

    println!(
        "[结束] 实收 {total} 字节（含响应头/分块框架），总耗时 {:.1}s",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
