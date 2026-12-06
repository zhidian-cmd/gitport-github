//! 孤岛下载器纯逻辑单测：URL 拼装、跳转解析、切分重分不依赖网络。

use super::*;

#[test]
fn file_name_from_url_strips_query() {
    assert_eq!(
        file_name_of("https://github.com/a/b/releases/download/v1/DevSidecar.exe"),
        "DevSidecar.exe"
    );
    assert_eq!(
        file_name_of("https://release-assets.githubusercontent.com/asset/abc?sp=r&sig=xyz&filename=DevSidecar.exe"),
        "abc",
        "签名参数整段剥掉, 不留 ? 后面的东西"
    );
    assert_eq!(file_name_of("https://github.com/a/b/"), "download.bin");
}

#[test]
fn mirror_url_template_and_bare() {
    let orig = "https://github.com/cli/cli/releases/download/v2.0.0/gh.zip";
    assert_eq!(
        mirror_url("https://gh-proxy.com", "", orig),
        format!("https://gh-proxy.com/{orig}")
    );
    assert_eq!(
        mirror_url("https://gh-proxy.com", "{mirror}/{url}", orig),
        format!("https://gh-proxy.com/{orig}")
    );
    assert_eq!(
        mirror_url("https://gh-proxy.com", "{mirror}/gh/{owner}/{repo}@{ref}/{path}", orig),
        "https://gh-proxy.com/gh/cli/cli@releases/download/v2.0.0/gh.zip"
    );
}

#[test]
fn resolve_location_absolute_and_relative() {
    let base = "https://github.com/a/b/releases/download/v1/f.exe";
    assert_eq!(
        resolve_location(base, "https://cdn.example/x"),
        "https://cdn.example/x"
    );
    assert_eq!(
        resolve_location(base, "/objects/x"),
        "https://github.com/objects/x"
    );
    assert_eq!(
        resolve_location(base, "next.bin"),
        "https://github.com/a/b/releases/download/v1/next.bin"
    );
}

#[test]
fn chunks_cover_remaining_exactly() {
    // 模拟切分：总 1MB+16KB，7 通道，验证片区间首尾连续、末尾不超总长。
    let total = 1024 * 1024 + PROBE_LEN;
    let n = 7usize;
    let remaining = total - PROBE_LEN;
    let chunk = CHUNK_MIN.max(remaining / (n as u64 * 8).max(1));
    let count = ((remaining + chunk - 1) / chunk) as usize;
    let start = |i: usize| PROBE_LEN + i as u64 * chunk;
    let end = |i: usize| start(i).saturating_add(chunk).min(total);
    assert_eq!(start(0), PROBE_LEN);
    assert_eq!(end(count - 1), total);
    for i in 1..count {
        assert_eq!(start(i), end(i - 1), "片 {i} 起点接不上前片终点");
    }
    // 轮转均分：每通道片数差不超过 1。
    let mut per = vec![0usize; n];
    for i in 0..count {
        per[i % n] += 1;
    }
    assert!(per.iter().max().unwrap() - per.iter().min().unwrap() <= 1);
}

#[test]
fn regroup_marks_zero_speed_dead() {
    let n = 3;
    let shared = Arc::new(Mutex::new(Shared {
        queues: vec![VecDeque::from([0, 3]), VecDeque::from([1, 4]), VecDeque::from([2, 5])],
        pool: VecDeque::new(),
        phase: 1,
        done: vec![1024, 0, 2048], // 中间那路零速
        alive: vec![true, true, true],
    }));
    let log: LogFn = Arc::new(|_| {});
    regroup(&shared, n, &log);
    let g = shared.lock().unwrap();
    assert_eq!(g.phase, 2);
    assert_eq!(g.pool.len(), 6, "所有未下片进公共池");
    assert!(!g.alive[1], "零速通道被掐断");
    assert!(g.alive[0] && g.alive[2]);
}
