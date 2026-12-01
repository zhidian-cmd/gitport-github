//! pixiv 直通门（download 科室的 h1.1 专用单间）：裸域 pixiv.net 专用。
//!
//! 背景：无 SNI 拨号下 pixiv 边缘对 h2 会话以 421 拒答（Misdirected Request），
//! 且 421 触发 IP 4 小时冷却连坐，把表内仅有的两台 IP 连 *.pixiv.net 全家
//! 堵死；而 h1.1 无 SNI 实测是 301 正常跳 www。所以裸域不走 h2 会话池，
//! 由本门向通道池点名要 h1.1 通道（表内串发游标现成：查表、读游标、成功
//! 驻留失败前移），请求直发响应直回；301 不跟——浏览器自己带 cookie 跳
//! www.pixiv.net，登录态不丢。门全灭直接 502：直连腿同路，交回总机重复
//! 拨号毫无意义；DNS 备用腿是污染假 IP，永不踏足。

use crate::pool::dial::Dialed;
use crate::server::mitm::path_of;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream::{self, H1Upstream};
use crate::util::LogFn;
use bytes::Bytes;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// 门只认的裸域（www 与 *.pixiv.net 走现有 h2 路径，与本门无关）。
pub(crate) const PIXIV_BARE: &str = "pixiv.net";

/// 通道点名窗：与下载门建连窗同量级，串发拨完游标名单即收。
const DIAL_WINDOW: Duration = Duration::from_millis(2500);
/// 响应头预算：裸域响应是 301/403 这类小头，5s 足够；体不限时流式。
const HEAD_BUDGET: Duration = Duration::from_secs(5);

/// 进门资格：裸域 pixiv.net（方法由总机把关，只放 GET/HEAD）。
pub(crate) fn admissible(host: &str) -> bool {
    host.eq_ignore_ascii_case(PIXIV_BARE)
}

/// 门入口：向通道池点一条 h1.1 通道，请求直发响应直回。
/// None = 门全灭（通道池拨空/请求失败），总机直接 502。
pub(in crate::server::mitm) async fn enter(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
) -> Option<hyper::Response<BoxBody>> {
    let path = path_of(out.uri());
    let label = format!("{host}{path}");
    let mut up = dial_h1(host, &label, log).await?;
    let req = passthrough(out, host)?;
    match upstream::stream_on_h1(&mut up, req, HEAD_BUDGET).await {
        Ok(resp) => {
            // 体 EOF 前通道不许死：PinnedBody 持柄到流尽才放。
            let (parts, body) = resp.into_parts();
            Some(hyper::Response::from_parts(
                parts,
                BoxBody::new(PinnedBody {
                    body,
                    _up: Some(up),
                }),
            ))
        }
        Err(e) => {
            (log)(&format!("[pixiv门] {label} h1.1 请求失败({e}), 交 502"));
            None
        }
    }
}

/// 通道池点名一条 h1.1（表内串发游标，成功驻留失败前移），失败交 None。
async fn dial_h1(host: &str, label: &str, log: &LogFn) -> Option<H1Upstream> {
    let t0 = Instant::now();
    for conn in crate::pool::h1_channels(host, 1, DIAL_WINDOW, Some(log)).await {
        match conn {
            Dialed::Tls(tls) => match upstream::h1_from_dialed(host, Dialed::Tls(tls)).await {
                Ok(up) => {
                    (log)(&format!(
                        "[pixiv门] {label} h1.1 通道到位({}ms)",
                        t0.elapsed().as_millis()
                    ));
                    return Some(up);
                }
                Err(e) => (log)(&format!("[pixiv门] {label} h1 握手失败: {e}")),
            },
            Dialed::Plain(_) => unreachable!("点名通道恒 Tls"),
        }
    }
    (log)(&format!("[pixiv门] {label} 通道池拨空, 交 502"));
    None
}

/// 请求直通构造：剥逐跳头，其余原样保留（cookie/UA/referer 全带上，登录态
/// 不丢）；Host 显式注入（h1 裸 SendRequest 不自动生成），URI 补全成绝对
/// 形式。构造失败交 None（不至于发生：GET/HEAD 请求头均合法）。
fn passthrough(out: &hyper::Request<BoxBody>, host: &str) -> Option<hyper::Request<BoxBody>> {
    let url = format!("https://{host}{}", path_of(out.uri()));
    let mut b = hyper::Request::builder().method(out.method()).uri(&url);
    for (k, v) in out.headers() {
        let low = k.as_str().to_lowercase();
        if upstream::is_hop_by_hop(&low) || low == "host" {
            continue;
        }
        b = b.header(k, v);
    }
    b.header(http::header::HOST, host)
        .body(protocol::empty_body())
        .ok()
}

/// 持柄响应体：帧转发到 EOF 才放通道（Drop 即断连）；流中途报错同样放。
struct PinnedBody {
    body: BoxBody,
    _up: Option<H1Upstream>,
}

impl http_body::Body for PinnedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Ready(None) => {
                this._up = None; // 流尽放柄，连接随 Drop 断连
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_pixiv.rs"]
mod tests;
