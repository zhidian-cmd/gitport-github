//! merge：分片拼装纯工具。收乱序分片按起始位置拼成完整文件字节，校验无缝
//! 隙、无重叠、总长与标称一致。不联网、不落盘、不知道任何调用方的存在——
//! 成品给谁、存哪里，调用方自便（资产库落盘是后话，release 写文件也是后话）。

/// 校验并拼装：segments = (起始偏移, 字节) 列表，可乱序；expected_total = 完整文件字节数。
/// 任一校验不过（缺口/重叠/总长不符）返回 Err，调用方放弃本次交付。
pub(crate) fn assemble(
    mut segments: Vec<(u64, Vec<u8>)>,
    expected_total: u64,
) -> Result<Vec<u8>, String> {
    segments.sort_by_key(|(s, _)| *s);
    let mut pos = 0u64;
    let mut out = Vec::with_capacity(expected_total.min(u64::from(u32::MAX)) as usize);
    for (start, data) in segments {
        if start != pos {
            return Err(format!(
                "分片不连续: 期望起点 {pos}, 实得 {start} (缺口 {}, 重叠 {})",
                start.saturating_sub(pos),
                pos.saturating_sub(start)
            ));
        }
        pos += data.len() as u64;
        out.extend_from_slice(&data);
    }
    if pos != expected_total {
        return Err(format!("拼装总长 {pos} ≠ 标称 {expected_total}"));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/merge_tests.rs"]
mod merge_tests;
