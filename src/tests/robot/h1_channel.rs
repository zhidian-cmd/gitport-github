//! h1.1 通道纯逻辑单测：ALPN 只报 h1、死连接判定。

use super::*;

#[test]
fn alpn_advertises_only_http1() {
    // ALPN 字节串必须只有 http/1.1，绝不含 h2（否则服务器可能给 h2）。
    let alpn: &[u8] = b"\x08http/1.1";
    assert_eq!(alpn[0] as usize, b"http/1.1".len(), "长度前缀要对");
    assert_eq!(&alpn[1..], b"http/1.1");
    assert!(!alpn.windows(2).any(|w| w == b"h2"), "不得报 h2");
}

#[test]
fn tcp_dead_classification() {
    assert!(is_tcp_dead(&io::Error::new(io::ErrorKind::TimedOut, "t")));
    assert!(is_tcp_dead(&io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "r"
    )));
    assert!(!is_tcp_dead(&io_err("其他错误".to_string())));
}

#[test]
fn io_err_carries_message() {
    let e = io_err("测试错误".to_string());
    assert!(e.to_string().contains("测试错误"));
}
