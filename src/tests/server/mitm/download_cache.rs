//! 下载缓存纯逻辑单测，不碰真实网络；分片缓冲进程级全局，并行互踩故全部串行。

use super::*;

fn lock() -> std::sync::MutexGuard<'static, ()> {
    crate::pool::TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

#[test]
fn open_part_append_reports_existing_len() {
    let _g = lock();
    reset().expect("清缓冲");
    let (p, have0) = open_part_append(100).expect("打开");
    assert_eq!(have0, 0);
    p.write_all(b"12345").unwrap();
    let (_p, have) = open_part_append(100).expect("再开");
    assert_eq!(have, 5, "已下字节 = 内存缓冲已有长度");
}

#[test]
fn merge_concats_parts_in_start_order() {
    let _g = lock();
    reset().expect("清缓冲");
    open_part_append(0).unwrap().0.write_all(b"AAAA").unwrap();
    open_part_append(4).unwrap().0.write_all(b"BB").unwrap();
    let target = cache_dir().join("merged.bin");
    let n = merge(&target, 6).expect("合并");
    assert_eq!(n, 6);
    assert_eq!(std::fs::read(&target).unwrap(), b"AAAABB");
    let _ = std::fs::remove_dir_all(cache_dir());
}

#[test]
fn merge_rejects_gap() {
    let _g = lock();
    reset().expect("清缓冲");
    open_part_append(0).unwrap().0.write_all(b"AA").unwrap();
    open_part_append(4).unwrap().0.write_all(b"B").unwrap();
    let target = cache_dir().join("gap.bin");
    assert!(merge(&target, 3).is_err(), "起点有缺口必须报错");
    let _ = std::fs::remove_dir_all(cache_dir());
}

#[test]
fn reset_clears_all_parts() {
    let _g = lock();
    reset().expect("清缓冲");
    open_part_append(0).unwrap().0.write_all(b"AAAA").unwrap();
    reset().unwrap();
    let (_p, have) = open_part_append(0).unwrap();
    assert_eq!(have, 0, "reset 后缓冲清空");
}

#[test]
fn existing_parts_sorted_and_len() {
    let _g = lock();
    reset().expect("清缓冲");
    open_part_append(10).unwrap().0.write_all(b"aa").unwrap();
    open_part_append(2).unwrap().0.write_all(b"bbb").unwrap();
    let parts = existing_parts();
    assert_eq!(parts, vec![(2, 3), (10, 2)], "按起点升序、带长度");
}
