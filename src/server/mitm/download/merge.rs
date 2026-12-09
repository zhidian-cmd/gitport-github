//! merge：分片拼装纯工具——乱序分片按起始位置拼成完整字节，校验无缺口无重叠总长一致；
//! 不联网不落盘，成品给谁调用方自便。

/// 起点推进校验：start 必须恰等于期望游标（缺口/重叠即 Err）；cache.rs 与 assemble 共用。
pub(crate) fn check_sequential(start: u64, expect: u64) -> Result<(), String> {
    if start != expect {
        return Err(format!(
            "分片不连续: 期望起点 {expect}, 实得 {start} (缺口 {}, 重叠 {})",
            start.saturating_sub(expect),
            expect.saturating_sub(start)
        ));
    }
    Ok(())
}

/// 校验并拼装：segments 可乱序；缺口/重叠/总长不符返回 Err。
pub(crate) fn assemble(
    mut segments: Vec<(u64, Vec<u8>)>,
    expected_total: u64,
) -> Result<Vec<u8>, String> {
    segments.sort_by_key(|(s, _)| *s);
    let mut pos = 0u64;
    let mut out = Vec::with_capacity(expected_total.min(u64::from(u32::MAX)) as usize);
    for (start, data) in segments {
        check_sequential(start, pos)?;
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
