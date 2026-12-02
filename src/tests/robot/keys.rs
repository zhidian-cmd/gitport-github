//! doh 模块纯逻辑测试：JSON 解析出 ech 公钥字节；解析不到给出说得清的错。

use super::{ech_from_json, ech_from_record};

/// 标准答案：cloudflare-ech.com 的 type65 记录（阿里 DoH JSON 版式），ech 是
/// 合法 base64（含 padding）。
#[test]
fn parses_ech_from_https_answer() {
    let body = r#"{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,
        "Question":[{"name":"cloudflare-ech.com","type":65}],
        "Answer":[{"name":"cloudflare-ech.com","type":65,"TTL":300,
        "data":"1 . alpn=\"h3,h2\" ipv4hint=104.16.249.129 ech=Zm9vYmFy"}]}"#;
    let cfg = ech_from_json(body).expect("应解析出公钥");
    assert_eq!(cfg, b"foobar");
}

/// 多条 Answer 时跳过非 65 类型；ech 不在首条也能拿到。
#[test]
fn picks_type65_among_answers() {
    let body = r#"{"Status":0,
        "Answer":[
            {"name":"x.com","type":1,"TTL":60,"data":"104.16.249.129"},
            {"name":"x.com","type":65,"TTL":300,"data":"1 . alpn=h2 ech=Zm9vYg=="},
            {"name":"x.com","type":28,"TTL":60,"data":"2606:4700::1111"}
        ]}"#;
    let cfg = ech_from_json(body).expect("应从第二条拿到");
    assert_eq!(cfg, b"foob");
}

/// 记录里没有 ech 参数 → 明说；NODATA（无 Answer）→ 明说；Status 非 0 → 明说。
#[test]
fn errors_are_speakable() {
    let no_ech = r#"{"Status":0,"Answer":[{"name":"x.com","type":65,"TTL":300,"data":"1 . alpn=h2"}]}"#;
    assert!(ech_from_json(no_ech).unwrap_err().contains("ech 参数"));
    let nodata = r#"{"Status":0}"#;
    assert!(ech_from_json(nodata).unwrap_err().contains("Answer"));
    let servfail = r#"{"Status":2}"#;
    assert!(ech_from_json(servfail).unwrap_err().contains("Status"));
    assert!(ech_from_json("不是JSON").unwrap_err().contains("JSON"));
}

/// ech_from_record 单条记录级：带引号/裸 token 都吃；空参数报错。
#[test]
fn record_level_extraction() {
    assert_eq!(
        ech_from_record("1 . alpn=h2 ech=Zm9vYmFy").unwrap().unwrap(),
        b"foobar"
    );
    assert_eq!(
        ech_from_record("1 . ech=\"Zm9vYg==\" ipv4hint=1.2.3.4")
            .unwrap()
            .unwrap(),
        b"foob"
    );
    assert!(ech_from_record("1 . alpn=h2").unwrap().is_none());
    assert!(ech_from_record("1 . ech=").is_err());
    assert!(ech_from_record("1 . ech=@@@").is_err());
}
