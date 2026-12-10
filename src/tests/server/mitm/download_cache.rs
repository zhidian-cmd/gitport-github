//! 下载缓存纯逻辑单测：片文件名、断点追加、合并拼装。不碰真实网络。
//! 缓存目录是进程级全局（exe 同目录），并行测试会互踩，全部串行。

use super::*;

fn lock() -> std::sync::MutexGuard<'static, ()> {
    crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

#[test]
fn part_path_uses_start_offset() {
    let _g = lock();
    let p = part_path(16 * 1024);
    assert!(
        p.to_string_lossy().ends_with("16384.part"),
        "片文件名以起点偏移命名: {}",
        p.display()
    );
}

#[test]
fn merge_concats_parts_in_start_order() {
    let _g = lock();
    reset().expect("建缓存目录");
    std::fs::write(part_path(0), b"AAAA").unwrap();
    std::fs::write(part_path(4), b"BB").unwrap();
    let target = cache_dir().join("merged.bin");
    let n = merge(&target, 6).expect("合并");
    assert_eq!(n, 6);
    assert_eq!(std::fs::read(&target).unwrap(), b"AAAABB");
    let _ = std::fs::remove_dir_all(cache_dir());
}

#[test]
fn open_part_append_reports_existing_len() {
    let _g = lock();
    reset().expect("建缓存目录");
    std::fs::write(part_path(100), b"12345").unwrap();
    let (_f, have) = open_part_append(100).expect("打开");
    assert_eq!(have, 5, "已下字节 = 文件现有长度");
    let _ = std::fs::remove_dir_all(cache_dir());
}

#[test]
fn existing_parts_sorted_and_len() {
    let _g = lock();
    reset().expect("建缓存目录");
    std::fs::write(part_path(10), b"aa").unwrap();
    std::fs::write(part_path(2), b"bbb").unwrap();
    let parts = existing_parts();
    assert_eq!(parts, vec![(2, 3), (10, 2)], "按起点升序、带长度");
    let _ = std::fs::remove_dir_all(cache_dir());
}
