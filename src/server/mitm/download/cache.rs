//! 分片缓冲：进程内按片起点索引的内存块，断点=该块已下字节数；完成时一次性拼接写盘。
//! 不再落 .part 临时文件——分片全程内存，只有最终目标文件写一次盘。

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// 全局分片表：key=片起点，value=已下字节。进程级一份，reset 清空。
static PARTS: OnceLock<Mutex<BTreeMap<u64, Vec<u8>>>> = OnceLock::new();

fn parts() -> &'static Mutex<BTreeMap<u64, Vec<u8>>> {
    PARTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// 缓存目录：仅流式临时文件与日志用；分片已不落盘。
pub fn cache_dir() -> PathBuf {
    crate::settings::exe_dir().join(".cache").join("tmp")
}

/// 新任务开始前清空旧缓冲，保证断点只认本次。
pub fn reset() -> Result<(), String> {
    parts().lock().unwrap_or_else(|e| e.into_inner()).clear();
    Ok(())
}

/// 某片的内存写句柄：只记起点，写时锁全局表往对应块追加。
pub struct MemPart {
    start: u64,
}

impl MemPart {
    pub fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        let mut m = parts().lock().unwrap_or_else(|e| e.into_inner());
        m.entry(self.start).or_default().extend_from_slice(buf);
        Ok(())
    }

    pub fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

/// 打开某片内存缓冲并报告已有长度；调用方从 start+已下续传。
pub fn open_part_append(start: u64) -> Result<(MemPart, u64), String> {
    let m = parts().lock().unwrap_or_else(|e| e.into_inner());
    let have = m.get(&start).map(|v| v.len() as u64).unwrap_or(0);
    Ok((MemPart { start }, have))
}

/// 已存在的片 (起点, 长度)，按起点升序。（仅测试用；合并直接读全局表）
#[cfg(test)]
pub fn existing_parts() -> Vec<(u64, u64)> {
    let m = parts().lock().unwrap_or_else(|e| e.into_inner());
    m.iter().map(|(s, v)| (*s, v.len() as u64)).collect()
}

/// 起点推进校验：start 必须恰等于期望游标（缺口/重叠即 Err）。cache 与 shard_fetch 拼装共用。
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

/// 按起点排序拼进目标文件。动文件前先校验首尾相接+总长吻合，不符即报错，不写半个坏文件。
/// 内存块按起点顺序一次性写盘——只有这一次磁盘写。
pub fn merge(target: &Path, total: u64) -> Result<u64, String> {
    let m = parts().lock().unwrap_or_else(|e| e.into_inner());
    if m.is_empty() {
        return Err("没有可合并的分片".to_string());
    }
    let mut expect = 0u64;
    for (start, v) in m.iter() {
        check_sequential(*start, expect)?;
        expect += v.len() as u64;
    }
    if expect != total {
        return Err(format!(
            "分片自检失败: 拼接总长 {expect}B != 文件总长 {total}B (差 {}B)",
            total.abs_diff(expect)
        ));
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("建目标目录失败: {e}"))?;
    }
    let mut out = std::fs::File::create(target).map_err(|e| format!("创建目标文件失败: {e}"))?;
    let mut written = 0u64;
    for v in m.values() {
        out.write_all(v)
            .map_err(|e| format!("合并写盘失败: {e}"))?;
        written += v.len() as u64;
    }
    out.flush().map_err(|e| format!("刷盘失败: {e}"))?;
    Ok(written)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_cache.rs"]
mod tests;
