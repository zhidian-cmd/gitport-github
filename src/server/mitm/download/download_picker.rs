//! 下载通道机器人收容层：⑤发报/⑥手册/⑦车队收拢后，仅剩通道架门面（领/还/入架/除名）
//! 与响应形状判定（纯头响应），保持下载门调用面不变；⑨下载门重写后退役。
use crate::server::protocol::BoxBody;

pub(crate) use super::rack::Channel;
use super::rack;

/// 以下领/收工/除名全是薄封装：户口唯一在通道架，这里只保持门调用面不变。
/// 归还：通道跑完连接交回户口置空闲。
pub(crate) fn restock(key: &str, ch: Channel) {
    rack::restock(key, ch);
}

/// 整批入架（首队产出原序保留，全部置待命——慢腿不淘汰，ECT 会少派活）。
pub(crate) fn stock_put(key: &str, chans: Vec<Channel>) {
    for c in chans {
        rack::register_channel(key, c);
    }
}

/// 领 n 条（爬坡升序优先）；只吃在架空闲，补拨走 topup。
pub(crate) fn take(key: &str, n: usize) -> Vec<Channel> {
    rack::take(key, n)
}

/// 救援快取一条，绝不拨号。
pub(crate) fn try_spare(key: &str) -> Option<Channel> {
    rack::try_spare(key)
}

/// 户口除名（通道失效/被弃，本体由调用方 Drop 断连）。
pub(crate) fn retire(key: &str, id: u64) {
    rack::retire_chan(key, id);
}

/// 纯头响应（204/304/Content-Length: 0）没有数据阶段。
pub(crate) fn no_body_resp(resp: &hyper::Response<BoxBody>) -> bool {
    matches!(
        resp.status(),
        http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
    ) || resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        == Some("0")
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_picker.rs"]
mod tests;
