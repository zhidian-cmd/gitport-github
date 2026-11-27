//! 大小分档（方案 §5.5）：<4MB 池内闭环，按档切 1/2/3/4/8/16 片；>4MB 切 32 片交派发器。
//! 分档数字按用户原话保留（含 516K，不改成 512K）。

/// 4MB 硬边界：≥ 此值走派发器 ECT 竞速，< 此值通道池自己闭环。
pub(crate) const ECT_THRESHOLD: u64 = 4 * 1024 * 1024;

/// 按文件总长给片数。
///
/// ≤128KB 单流（返回 1，不分片）；128–256KB 两片；256–516KB 三片；
/// 516KB–1MB 四片；1–2MB 八片；2–4MB 十六片；≥4MB 三十二片（交派发器）。
pub(crate) fn segments_for(total: u64) -> usize {
    const K: u64 = 1024;
    const M: u64 = 1024 * K;
    if total <= 128 * K {
        1
    } else if total <= 256 * K {
        2
    } else if total <= 516 * K {
        3
    } else if total <= M {
        4
    } else if total <= 2 * M {
        8
    } else if total < ECT_THRESHOLD {
        16
    } else {
        32
    }
}
