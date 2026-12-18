//! 探路辅助：探测 Range 请求大小常量 + 按来源取通道（表内/表外统一走池）。

use crate::pool::ledger::H2Upstream;
use crate::util::LogFn;

/// 探测 Range 请求大小（与服务端肯推多少有关，与首片大小无关——首片=第一帧，多大记多大）。
pub const PROBE_LEN: u64 = 256 * 1024;

/// 按来源取通道：表内走池，表外 by-name 建通道入池。
pub async fn open_source(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    if crate::robot::route::dial_targets(host).is_some() {
        crate::pool::get_or_build(host, log).await.map(|(u, _)| u)
    } else {
        crate::pool::get_or_build_by_name(host, log).await
    }
}
