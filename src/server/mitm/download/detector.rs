//! 流检测器：读 MirrorLoad 的流数，判通道是否静止（可派新片）。
//! 卡住通道由 ECT（在途字节/爬坡）自然避开，段级停滞由切尾器另判，这里不再判冻结。
use super::mirror::MirrorLoad;
use std::sync::atomic::Ordering;

/// 通道当前有流在跑（在途流数 > 0）。归零=片下完，通道转闲，可派新片。
pub(crate) fn active(load: &MirrorLoad) -> bool {
    load.in_flight_streams.load(Ordering::Relaxed) > 0
}
