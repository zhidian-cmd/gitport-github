//! 镜像机器人（阶段②）：settings 注册表 → 系统 DNS → TCP+TLS → ALPN h2 → H2Upstream。
//! 只有通道池/派发器前置可以调用；不读 routes.json（那是 GitHub 边缘 IP 的首启种子）。
use crate::pool::dial::{dial_tls_simple, Dialed};
use crate::server::upstream::{self, H2Upstream};
use crate::util::LogFn;
use std::time::Duration;

/// 单家镜像建连预算：拨号 + h2 握手，超时就跳过这家，不拖住面板。
const CONNECT_BUDGET: Duration = Duration::from_secs(8);

/// 按镜像 base URL 建一条 h2 通道并登记进池；池里同 key 已有通道则直接复用。
pub(super) async fn connect(mirror_base: &str, log: &LogFn) -> Result<H2Upstream, String> {
    let uri: http::Uri = mirror_base
        .parse()
        .map_err(|_| format!("非法镜像地址: {mirror_base}"))?;
    let host = uri
        .host()
        .ok_or_else(|| format!("镜像地址缺 host: {mirror_base}"))?
        .to_string();
    let connect_one = async {
        let tls = dial_tls_simple(&host).await.map_err(|e| e.to_string())?;
        // 用镜像域名（而非 IP）作池 key：routes.json 里没有镜像 IP。
        let up = upstream::h2_from_dialed(&host, Dialed::Tls(tls), &host, log).await?;
        Ok::<_, String>(upstream::store_h2(&host, up))
    };
    tokio::time::timeout(CONNECT_BUDGET, connect_one)
        .await
        .map_err(|_| format!("镜像 {host} 建连超时"))?
}
