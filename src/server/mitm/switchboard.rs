//! 总机：URL 级分诊单点；下载四类→download 门，其余→直连；mitm_http 只管缓冲与善后。
use super::{download, gh_defuse, get_direct, mitm_unavailable, UpstreamInfo};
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
    // 下载门：带认得 Range 的 GET 全归门（资格判定前置，与分片同构）。
    // 镜像有货吃镜像+直连混编，零镜像直连腿独立发车，门自足；全灭直接 502。
    if is_simple && download::wants(out_body.method(), out_body.headers()) {
        if let Some(resp) = download::enter(log, out_body, host, info).await {
            return Ok((resp, "download"));
        }
    }
    let mut resp = match get_direct(log, out_body, host, info, replay).await {
        Ok(r) => r,
        Err(e) => {
            (log)(&format!("[MITM] {host}{path} 上游失败: {e}"));
            // 受管域全在表内，系统 DNS 解不出新信息还可能给污染 IP——不问 DNS，直接兜底页。
            return Err(mitm_unavailable(
                req,
                host,
                "直连不可用, 疑似封锁窗口期, 代理正在按表自动重试。",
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
