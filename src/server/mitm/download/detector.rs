//! 流检测器（阶段②）：读 MirrorLoad 的流数/字节数，区分「下完转闲」与「有流但字节停滞」。
use super::super::mirror::MirrorLoad;
use std::sync::atomic::Ordering;

/// 通道当前有流在跑（在途流数 > 0）。归零=片下完，通道转闲，不是冻结。
pub(crate) fn active(load: &MirrorLoad) -> bool {
    load.in_flight_streams.load(Ordering::Relaxed) > 0
}

/// 冻结：流还在跑，但采样窗口内字节数一点没涨。切尾对象，不直接断连。
pub(crate) fn frozen(load: &MirrorLoad, bytes_before: u64, bytes_after: u64) -> bool {
    active(load) && bytes_after == bytes_before
}

/// 采样字节数（在途字节随帧归还，覆盖内同时被减，用失败窗/流数之外另看原始计数时以流数为准）。
pub(crate) fn bytes(load: &MirrorLoad) -> u64 {
    load.in_flight_bytes.load(Ordering::Relaxed)
}
