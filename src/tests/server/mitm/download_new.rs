//! 孤岛下载器纯逻辑单测：URL 拼装、文件名提取、按来源数切分不依赖网络。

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
fn chunks_cover_remaining_by_source_count() {
    // 按来源数切：总 1MB+16KB，7 个来源，验证片区间首尾连续、末尾恰好吃到总长。
    let total = 1024 * 1024 + probe::PROBE_LEN;
    let n = 7u64;
    let remaining = total - probe::PROBE_LEN;
    let chunk = remaining.div_ceil(n).max(1);
    let start = |i: u64| probe::PROBE_LEN + i * chunk;
    let end = |i: u64| (start(i) + chunk).min(total);
    // 7 片，末尾一片吃到总长。
    assert_eq!(start(0), probe::PROBE_LEN);
    assert_eq!(end(6), total);
    for i in 1..7u64 {
        assert_eq!(start(i), end(i - 1), "片 {i} 起点接不上前片终点");
    }
    // 总覆盖 = 剩余字节。
    let covered: u64 = (0..7).map(|i| end(i) - start(i)).sum();
    assert_eq!(covered, remaining, "切分必须精确覆盖剩余");
}

#[test]
fn single_source_takes_all_remaining() {
    // 只有一个来源：一片吃下全部剩余。
    let total = 500_000u64;
    let remaining = total - probe::PROBE_LEN;
    let chunk = remaining.div_ceil(1).max(1);
    assert_eq!(chunk, remaining);
    assert_eq!(probe::PROBE_LEN + chunk, total);
}

#[test]
fn follow_allowed_only_same_or_subdomain() {
    assert!(follow_allowed("gh-proxy.org", "gh-proxy.org"));
    assert!(follow_allowed("gh-proxy.org", "cdn.gh-proxy.org"));
    assert!(!follow_allowed("gh-proxy.org", "evil.com"));
    assert!(!follow_allowed("gh-proxy.org", "gh-proxy.org.evil.com"));
    assert!(!follow_allowed("gh-proxy.org", "evilgh-proxy.org"));
}

#[test]
fn target_path_never_overwrites_existing_file() {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("gitport_tp_{uniq}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("建临时目录");
    let url = "https://github.com/a/b/releases/download/v1/app.exe";
    std::fs::write(dir.join("app.exe"), b"old").expect("写原文件");

    let p = target_path(dir.to_str().expect("utf8 路径"), url).expect("取保存路径");
    assert_eq!(
        p.file_name().and_then(|s| s.to_str()),
        Some("app (1).exe"),
        "同名文件必须改名，不能覆盖"
    );
    assert_eq!(
        std::fs::read(dir.join("app.exe")).expect("原文件还在"),
        b"old"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn target_path_prefers_server_name_over_url_uuid() {
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("gitport_tpn_{uniq}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("建临时目录");
    // release-assets 签名 URL：末段是无后缀的 UUID。
    let url = "https://release-assets.githubusercontent.com/asset/70f95274-a300-4c52-918e-6f2ae0a5fac9?sp=r&sig=xyz";

    // 服务器给了 filename：必须用它，落出带 .exe 的正确名字。
    let p = target_path_named_or_url(dir.to_str().expect("utf8 路径"), url, Some("gitport-github.exe"))
        .expect("取保存路径");
    assert_eq!(
        p.file_name().and_then(|s| s.to_str()),
        Some("gitport-github.exe"),
        "服务器给了文件名就必须用，不能退回 URL 末段的 UUID"
    );

    // 服务器没给：才退回 URL 末段。
    let p2 = target_path_named_or_url(dir.to_str().expect("utf8 路径"), url, None)
        .expect("取保存路径");
    assert_eq!(
        p2.file_name().and_then(|s| s.to_str()),
        Some("70f95274-a300-4c52-918e-6f2ae0a5fac9"),
        "没给文件名才退回 URL 末段"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
