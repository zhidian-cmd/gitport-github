//! 聚合第三方域名解析：对外两个入口，点名要什么就问什么。
//! 要 IP 问 A 记录，要 ECH 问 HTTPS(type65) 记录；并发骨架共用，只有询问的东西不同。
//! 只有 robot 用——拨号现取 IP 点 ips，ECH 拨号取钥匙点 ech。

use std::net::SocketAddr;

/// 点名要 IP：系统 DNS + 三家 DoH 四路并发，去重滤内网/保留地址，端口恒 443。
pub async fn ips(host: &str) -> Vec<SocketAddr> {
    super::hands::resolve_quad(host, 443).await
}

/// 点名要 ECH 公钥：阿里 + DNSPod 两家 DoH 并发先到先用，按名缓存半小时。
pub async fn ech(name: &str) -> std::io::Result<Vec<u8>> {
    super::keys::ech_config(name).await
}
