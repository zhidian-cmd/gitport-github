use super::assemble;

/// 乱序分片拼装：按起始位置重排后无缝拼接，总长与标称一致。
#[test]
fn assemble_orders_and_joins() {
    let segs = vec![
        (4u64, b"BBB".to_vec()),
        (0u64, b"AAAA".to_vec()),
        (7u64, b"CC".to_vec()),
    ];
    let out = assemble(segs, 9).expect("乱序应可拼装");
    assert_eq!(out, b"AAAABBBCC");
}

/// 单段即全文件：起点 0、长度对上即通过。
#[test]
fn assemble_single_segment() {
    let out = assemble(vec![(0, b"hello".to_vec())], 5).expect("单段应通过");
    assert_eq!(out, b"hello");
}

/// 缺口拒绝：中段缺失，起点对不上。
#[test]
fn assemble_rejects_gap() {
    let segs = vec![(0u64, b"AA".to_vec()), (5u64, b"BB".to_vec())];
    let err = assemble(segs, 7).expect_err("缺口必须拒绝");
    assert!(err.contains("不连续"), "错误应说明不连续: {err}");
}

/// 重叠拒绝：前段把起点吃了。
#[test]
fn assemble_rejects_overlap() {
    let segs = vec![(0u64, b"AAA".to_vec()), (2u64, b"BB".to_vec())];
    let err = assemble(segs, 5).expect_err("重叠必须拒绝");
    assert!(err.contains("不连续"), "错误应说明不连续: {err}");
}

/// 总长不符拒绝：拼完长度与标称对不上。
#[test]
fn assemble_rejects_total_mismatch() {
    let segs = vec![(0u64, b"AA".to_vec())];
    let err = assemble(segs, 3).expect_err("总长不符必须拒绝");
    assert!(err.contains("总长"), "错误应说明总长: {err}");
}

/// 空文件：无分片、标称 0，通过且产出为空。
#[test]
fn assemble_empty_file() {
    let out = assemble(Vec::new(), 0).expect("空文件应通过");
    assert!(out.is_empty());
}
