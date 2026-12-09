//! 聚合解析：对外一个入口，输入 host，内部并发拿 A 记录 IP 与 ECH 公钥。
//! IP 复用 hands::resolve_quad（系统 DNS + 三家 DoH 四路并发去重）；
//! ECH 复用 keys::ech_config（阿里 + DNSPod 并发先到先用，按名缓存半小时）。
//! 只有 robot 用——拨号现取 IP、ECH 拨号取公钥都问这一个函数。

use std::net::SocketAddr;

/// 聚合解析结果：A 记录 IP + ECH 公钥。
pub struct Resolved {
    /// 四路并发去重后的可拨地址（已滤内网/保留地址）；可能为空。
    pub ips: Vec<SocketAddr>,
    /// ECH 公钥（type65 的 ech 参数字节）；多数域名没有 → Err(原因)。
    pub ech: Result<Vec<u8>, String>,
}

/// 把两路结果装进同一个返回：IP 不因 ECH 失败而丢，ECH 错误转成说得清的文案。
fn pack(ips: Vec<SocketAddr>, ech: std::io::Result<Vec<u8>>) -> Resolved {
    Resolved {
        ips,
        ech: ech.map_err(|e| e.to_string()),
    }
}

/// 聚合解析入口：输入 host，内部并发取 IP 与 ECH 公钥，两者都等齐才返回。
/// 端口恒 443（本进程只走 TLS 出口）。
pub async fn resolve(host: &str) -> Resolved {
    let (ips, ech) = tokio::join!(
        super::hands::resolve_quad(host, 443),
        super::keys::ech_config(host),
    );
    pack(ips, ech)
}

#[cfg(test)]
#[path = "../tests/robot/resolve.rs"]
mod tests;
