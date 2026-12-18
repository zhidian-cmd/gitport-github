//! 探路辅助：探测 Range 请求大小常量 + 探路响应判定工具。

use crate::server::upstream::BoxBody;
use bytes::Bytes;
use http_body_util::BodyExt;
use std::time::Instant;

/// 探测 Range 请求大小（与服务端肯推多少有关，与首片大小无关——首片=第一帧，多大记多大）。
pub const PROBE_LEN: u64 = 256 * 1024;

/// 探路响应形态：206 走分段，200 走单流写盘。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ProbeKind {
    Segmented,
    Stream,
}

/// 按响应状态码判定下载形态；其他状态直接报错（由调用方放回探测权让下一个源试）。
pub(crate) fn classify_status(status: http::StatusCode) -> Result<ProbeKind, String> {
    if status == http::StatusCode::PARTIAL_CONTENT {
        Ok(ProbeKind::Segmented)
    } else if status == http::StatusCode::OK {
        Ok(ProbeKind::Stream)
    } else {
        Err(format!("非预期状态 {status}"))
    }
}

/// 限时等首帧的结果：Got = 首个非空数据帧；其余三种收手原因由调用方各自处置。
pub(crate) enum FirstFrame {
    Got(Bytes),
    FrameErr(std::io::Error),
    Ended,
    Timeout,
}

/// 限时等首个非空数据帧（探路与流式下载共用）：空帧（h2 头帧）跳过，错误/流尽/超时收手；body 所有权原样奉还。
pub(crate) async fn first_data_frame(body: BoxBody, deadline: Instant) -> (FirstFrame, BoxBody) {
    let mut body = body;
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return (FirstFrame::Timeout, body);
        }
        match tokio::time::timeout(remain, body.frame()).await {
            Ok(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    if !d.is_empty() {
                        return (FirstFrame::Got(d.clone()), body);
                    }
                }
            }
            Ok(Some(Err(e))) => return (FirstFrame::FrameErr(e), body),
            Ok(None) => return (FirstFrame::Ended, body),
            Err(_) => return (FirstFrame::Timeout, body),
        }
    }
}

/// 从响应头读总长：206 看 Content-Range 的 `/总长`，200 看 Content-Length；都没有返回 0。
pub(crate) fn total_of<B>(resp: &hyper::Response<B>) -> u64 {
    if let Some(cr) = resp
        .headers()
        .get(http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(total) = cr.rsplit('/').next().and_then(|s| s.parse::<u64>().ok()) {
            return total;
        }
    }
    resp.headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// 非 2xx、或拿 HTML 挑战页糊弄的源不算数（公共镜像常见）。
pub(crate) fn usable<B>(resp: &hyper::Response<B>) -> bool {
    if !resp.status().is_success() {
        return false;
    }
    !resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.to_ascii_lowercase().contains("text/html"))
}

/// 私有仓库的链接把 token 写在查询串里，这种只许走直连，不给镜像。
pub(crate) fn has_token(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return false;
    };
    query.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        key.contains("token") || key.contains("sig") || key.contains("expires")
    })
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/first_win.rs"]
mod tests_first_win;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_206_segmented_and_200_stream() {
        assert_eq!(
            classify_status(http::StatusCode::PARTIAL_CONTENT).unwrap(),
            ProbeKind::Segmented
        );
        assert_eq!(
            classify_status(http::StatusCode::OK).unwrap(),
            ProbeKind::Stream
        );
    }

    #[test]
    fn classify_rejects_unexpected_status() {
        assert!(classify_status(http::StatusCode::FORBIDDEN).is_err());
        assert!(classify_status(http::StatusCode::NO_CONTENT).is_err());
    }
}
