//! 镜像手册测试：URL 模板转义、链归属、链开关语义、DNS 锁定缓存。
use super::*;
use std::time::Duration;

/// {url_enc} 转义口径：字母数字与 . - _ ~ 保留，其余（含中文与 ://）逐字节 %XX。
#[test]
fn fill_template_url_enc_keeps_unreserved_only() {
    let url = "https://raw.githubusercontent.com/a/b/main/文件 name.png?q=1";
    let out = fill_template("{mirror}/{url_enc}".to_string(), "https://m.example", url);
    assert_eq!(
        out,
        "https://m.example/https%3A%2F%2Fraw.githubusercontent.com%2Fa%2Fb%2Fmain%2F%E6%96%87%E4%BB%B6%20name.png%3Fq%3D1"
    );
    // 带 query 的 {url} 也必须编码：原样拼会让镜像把 ?q=1 当成自己的 query，
    // release-assets 的签名参数就是这样丢的。
    let plain = fill_template("{mirror}/{url}".to_string(), "https://m.example", url);
    assert_eq!(
        plain,
        "https://m.example/https%3A%2F%2Fraw.githubusercontent.com%2Fa%2Fb%2Fmain%2F%E6%96%87%E4%BB%B6%20name.png%3Fq%3D1"
    );
    // 无 query 的普通 release 路径保持原样，不影响已验证成功的链路。
    assert_eq!(
        fill_template(
            "{mirror}/{url}".to_string(),
            "https://m.example",
            "https://github.com/o/r/releases/download/v1/a.zip"
        ),
        "https://m.example/https://github.com/o/r/releases/download/v1/a.zip"
    );
    assert_eq!(url_for_suffix("https://x/a.png"), "https://x/a.png");
    assert_eq!(
        url_for_suffix("https://x/a?q=1&sig=2"),
        "https%3A%2F%2Fx%2Fa%3Fq%3D1%26sig%3D2"
    );
}

/// 链归属：release 下载路径归 release-assets，其余（archive/codeload/裸域）不归属。
#[test]
fn mirror_chain_host_dedicated() {
    assert_eq!(
        mirror_chain_host("github.com", "/o/r/releases/download/v1/f.exe"),
        "release-assets.githubusercontent.com"
    );
    assert_eq!(
        mirror_chain_host("github.com", "/o/r/archive/refs/tags/v1.tar.gz"),
        "github.com",
        "archive 迁池"
    );
    assert_eq!(
        mirror_chain_host("objects.githubusercontent.com", "/x"),
        "objects.githubusercontent.com"
    );
    assert_eq!(mirror_chain_host("github.com", "/o/r"), "github.com");
}

/// 开关语义：mirror_chain 只筛显示开启且未标红的镜像，所有归属域同一规则；
/// 域不在归属列表（如 raw 普通流量）一律空链。
#[test]
fn mirror_chain_filters_enabled_and_gates_hosts() {
    // 注册表是进程级全局态：持池锁防并行测试互刷。
    let _g = crate::pool::TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    crate::settings::save_worker_mirrors(vec![
        crate::settings::WorkerMirror {
            url: "https://on.example".into(),
            on: true,
            template: String::new(),
            invalid: false,
        },
        crate::settings::WorkerMirror {
            url: "https://off.example".into(),
            on: false,
            template: String::new(),
            invalid: false,
        },
        crate::settings::WorkerMirror {
            url: "https://bad.example".into(),
            on: true,
            template: String::new(),
            invalid: true,
        },
    ]);
    for h in [
        "release-assets.githubusercontent.com",
        "media.githubusercontent.com",
        "objects.githubusercontent.com",
    ] {
        assert_eq!(
            mirror_chain(h),
            vec!["https://on.example".to_string()],
            "{h} 链只留开启且未标红的镜像: {:?}",
            mirror_chain(h)
        );
    }
    assert!(
        mirror_chain("raw.githubusercontent.com").is_empty(),
        "raw 普通流量无镜像概念, 不在归属列表"
    );
    crate::settings::save_worker_mirrors(Vec::new());
}

/// 镜像解析缓存：10 分钟内锁同 IP，过期重新解析。
#[test]
fn mirror_dns_cache_pins_ip_until_expiry() {
    let host = "cache-test.example.invalid";
    // 清掉可能的历史项。
    mirror_dns().lock().unwrap().remove(host);
    assert!(dns_cached(host).is_none(), "初始无缓存");

    // 插一条当前时刻的解析结果。
    mirror_dns()
        .lock()
        .unwrap()
        .insert(host.to_string(), ("5.6.7.8".to_string(), std::time::Instant::now()));
    assert_eq!(dns_cached(host).as_deref(), Some("5.6.7.8"), "10 分钟内锁同 IP");
    assert_eq!(dns_cached(host).as_deref(), Some("5.6.7.8"), "再查仍同 IP（不串味）");

    // 把时刻挪到 11 分钟前：视为过期，不再命中。
    {
        let mut g = mirror_dns().lock().unwrap();
        g.insert(
            host.to_string(),
            ("5.6.7.8".to_string(), std::time::Instant::now() - Duration::from_secs(660)),
        );
    }
    assert!(dns_cached(host).is_none(), "过期后须重新解析");

    // 另一个域名不受影响（按域名分键）。
    mirror_dns()
        .lock()
        .unwrap()
        .insert("other.example.invalid".to_string(), ("9.9.9.9".to_string(), std::time::Instant::now()));
    assert_eq!(dns_cached("other.example.invalid").as_deref(), Some("9.9.9.9"));
    mirror_dns().lock().unwrap().clear();
}
