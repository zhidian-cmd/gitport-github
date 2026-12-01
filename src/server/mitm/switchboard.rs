//! 总机：URL 级分诊单点；下载四类→download 门，其余→直连+DNS 备用；mitm_http 只管缓冲与善后。
use super::{dns_direct_fetch, download, gh_defuse, get_direct, mitm_unavailable, UpstreamInfo};
use super::super::protocol::BoxBody;
use crate::util::LogFn;
use bytes::Bytes;
use http::Method;

/// 简单请求判定：GET/HEAD 才有下载门/缓存语义。
fn is_simple(method: &Method) -> bool {
    matches!(method, &Method::GET | &Method::HEAD)
}

/// 全科室路由：Ok = (响应, 真路由名)，包装交调用方；Err = 最终应答。
pub(super) async fn dispatch(
    log: &LogFn,
    req: &hyper::Request<hyper::body::Incoming>,
    out_body: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    info: &UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<
    (axum::response::Response<BoxBody>, &'static str),
    axum::response::Response<BoxBody>,
> {
    let is_simple = is_simple(out_body.method());
    // pixiv 裸域：无 SNI 下 h2 会被 421 拒答并触发 IP 冷却连坐，走 download
    // 科室的 h1.1 直通单间；门全灭直接 502（DNS 备用腿是污染假 IP，永不踏足）。
    if is_simple && download::pixiv::admissible(host) {
        return match download::pixiv::enter(log, out_body, host).await {
            Some(r) => Ok((r, "download")),
            None => Err(super::plain_502()),
        };
    }
    // 下载门：四类 GET 通道池直通；仅零镜像配置不接手回原链路（全灭直接 502）。
    if is_simple {
        if let Some(resp) = download::enter(log, out_body, host, info).await {
            return Ok((resp, "download"));
        }
    }
    let mut resp = match get_direct(log, out_body, host, info, replay).await {
        Ok(r) => r,
        Err(e) => {
            (log)(&format!("[MITM] {host}{path} 上游失败: {e}"));
            if is_simple {
                match dns_direct_fetch(log, out_body, host, info, replay).await {
                    Ok(r) => return Ok((r, "dns")),
                    Err(de) => {
                        (log)(&format!("[MITM] {host}{path} DNS 备用直连也失败({de})"));
                    }
                }
            }
            return Err(mitm_unavailable(
                req,
                host,
                "直连与 DNS 备用均不可用, 疑似封锁窗口期, 代理正在按表自动重试。",
            ));
        }
    };
    // 风控页：4xx/5xx 先试 gh_defuse 换血重放。
    if is_simple
        && (host == "github.com" || host == "api.github.com")
        && resp.status().as_u16() >= 400
    {
        match gh_defuse(log, host, info, out_body, replay).await {
            Ok(r) => resp = r,
            Err(e) => {
                (log)(&format!("[MITM] {host}{path} 风控页重试也失败: {e}"));
                return Err(mitm_unavailable(
                    req,
                    host,
                    "全部边缘均返回风控拦截页, 代理正在按表自动重试。",
                ));
            }
        }
    }
    Ok((resp, "direct"))
}
