//! 下载缓存：exe 同目录 `.cache/tmp`，每片一个 `{起点}.part`，边下边追加。
//! 断点 = 该文件当前长度；掐通道后文件留着，续传从「起点 + 长度」接着要。
//! 全部片到齐后按起点排序拼成目标文件。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// 缓存目录：exe 同目录 `.cache/tmp`（跟 exe 走，不写死 dist）。
pub fn cache_dir() -> PathBuf {
    crate::settings::exe_dir().join(".cache").join("tmp")
}

/// 新任务开始前清空旧残留，保证断点只认本次。
pub fn reset() -> Result<(), String> {
    let d = cache_dir();
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).map_err(|e| format!("建缓存目录失败: {e}"))
}

/// 某片缓存文件：以片起点偏移命名 `{start}.part`。
pub fn part_path(start: u64) -> PathBuf {
    cache_dir().join(format!("{start}.part"))
}

/// 打开某片的缓存并定位到已有长度（断点续写）。
/// 返回 (文件, 已下字节数)；调用方从「片起点 + 已下」续传。
pub fn open_part_append(start: u64) -> Result<(File, u64), String> {
    let p = part_path(start);
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&p)
        .map_err(|e| format!("打开缓存 {} 失败: {e}", p.display()))?;
    let have = f
        .metadata()
        .map_err(|e| format!("读缓存长度失败: {e}"))?
        .len();
    f.seek(SeekFrom::Start(have))
        .map_err(|e| format!("缓存定位失败: {e}"))?;
    Ok((f, have))
}

/// 把某片截断到指定长度（主流程切尾/冻结后按账本边界兜底截断；文件不存在则忽略）。
/// 幂等：长度不小于当前值时不动作。
pub fn truncate_part(start: u64, len: u64) -> Result<(), String> {
    let p = part_path(start);
    let Ok(f) = OpenOptions::new().write(true).open(&p) else {
        return Ok(()); // 文件还没建，无需截断
    };
    if f.metadata().map(|m| m.len()).unwrap_or(0) <= len {
        return Ok(());
    }
    f.set_len(len).map_err(|e| format!("截断分片 {} 失败: {e}", p.display()))
}

/// 扫缓存目录，返回已存在的片 (起点, 长度)，按起点升序。
pub fn existing_parts() -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(cache_dir()) else {
        return out;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(stem) = name.strip_suffix(".part") else {
            continue;
        };
        let Ok(start) = stem.parse::<u64>() else { continue };
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            out.push((start, meta.len()));
        }
    }
    out.sort_by_key(|(s, _)| *s);
    out
}

/// 合并前自检：分片必须从 0 起首尾相接、且总长恰为 total。
/// 在动目标文件之前把缺口/重叠精确报出来，不写半个坏文件。
pub fn verify_parts(total: u64) -> Result<(), String> {
    let parts = existing_parts();
    if parts.is_empty() {
        return Err("没有可合并的分片".to_string());
    }
    let mut expect = 0u64;
    for (start, len) in &parts {
        if *start != expect {
            let detail = if *start > expect {
                format!("缺失 [{expect}, {start}) 共 {}B", start - expect)
            } else {
                format!("重叠 [{start}, {expect}) 共 {}B", expect - start)
            };
            return Err(format!("分片自检失败: 期望起点 {expect}, 实得 {start} ({detail})"));
        }
        expect += len;
    }
    if expect != total {
        return Err(format!(
            "分片自检失败: 拼接总长 {expect}B != 文件总长 {total}B (差 {}B)",
            total.abs_diff(expect)
        ));
    }
    Ok(())
}

/// 合并：所有片按起点排序拼进目标文件，返回最终大小。
/// 分片必须从 0 起首尾相接，有缺口/重叠直接报错，不静默拼出坏文件。
pub fn merge(target: &Path) -> Result<u64, String> {
    let parts = existing_parts();
    if parts.is_empty() {
        return Err("没有可合并的分片".to_string());
    }
    let mut expect = 0u64;
    for (start, len) in &parts {
        if *start != expect {
            // 精确报出断裂区间：缺失 [expect, start) 或重叠（start < expect）。
            let detail = if *start > expect {
                format!("缺失 [{expect}, {start}) 共 {}B", start - expect)
            } else {
                format!("重叠 [{start}, {expect}) 共 {}B", expect - start)
            };
            let prev = if expect > 0 { format!(", 上一片止于 {expect}") } else { String::new() };
            return Err(format!(
                "分片不连续: 期望起点 {expect}, 实得 {start} ({detail}{prev})"
            ));
        }
        expect += len;
    }
    let mut out = File::create(target).map_err(|e| format!("创建目标文件失败: {e}"))?;
    let mut written = 0u64;
    for (start, _len) in parts {
        let p = part_path(start);
        let mut f = File::open(&p).map_err(|e| format!("打开分片 {} 失败: {e}", p.display()))?;
        written += io::copy(&mut f, &mut out)
            .map_err(|e| format!("合并 {} 失败: {e}", p.display()))?;
    }
    out.flush().map_err(|e| format!("刷盘失败: {e}"))?;
    Ok(written)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/download_cache.rs"]
mod tests;
