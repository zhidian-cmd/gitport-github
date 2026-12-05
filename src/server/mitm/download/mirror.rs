//! 镜像手册：镜像链归属、URL 模板拼装、DNS 锁定缓存、镜像取件（h2 客户端）与用法试探。
//! 手册只管"去哪拿、怎么拼地址"；线上发报归发报员，通道户口归通道架。

use super::wire;
use crate::robot::hands as dial;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream::{self, BROWSER_UA as MIRROR_UA};
use crate::util::LogFn;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 镜像 DNS 锁定缓存：域名 → (IP, 到期)；锁同一台服务器，速度账才可比。
const MIRROR_DNS_TTL: Duration = Duration::from_secs(600);
fn mirror_dns() -> &'static Mutex<HashMap<String, (String, Instant)>> {
    static M: OnceLock<Mutex<HashMap<String, (String, Instant)>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 查缓存，命中且未过期返回锁定 IP（纯逻辑便于测试）。
pub(super) fn dns_cached(host: &str) -> Option<String> {
    let g = mirror_dns().lock().unwrap();
    match g.get(host) {
        Some((ip, at)) if at.elapsed() < MIRROR_DNS_TTL => Some(ip.clone()),
        _ => None,
    }
}

/// 解析一次取首个 IPv4 存缓存锁 10 分钟，返回锁定 IP；失败交 None。
pub(super) async fn dns_resolve_and_pin(host: &str) -> Option<String> {
    let addrs = dial::resolve(host, 443).await.ok()?;
    let ip = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())?
        .ip()
        .to_string();
    let mut g = mirror_dns().lock().unwrap();
    g.retain(|_, (_, at)| at.elapsed() < MIRROR_DNS_TTL);
    g.insert(host.to_string(), (ip.clone(), Instant::now()));
    Some(ip)
}

/// 镜像链归属域（媒体 CDN 四域 + release 资产两域）；其余域无镜像概念。
const CHAIN_HOSTS: &[&str] = &[
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "media.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// 镜像链：查 settings.json 注册表，筛开启且未标红的当扁平名单；域不归属 = 空链。
pub(crate) fn mirror_chain(chain_host: &str) -> Vec<String> {
    if !CHAIN_HOSTS.contains(&chain_host) {
        return Vec::new();
    }
    crate::settings::worker_mirrors()
        .iter()
        .filter(|w| w.on && !w.invalid)
        .map(|w| w.url.clone())
        .collect()
}

/// github.com /releases/download/... → 归属 release-assets（302 落点域）。
pub(in crate::server::mitm) fn is_release_asset_path(host: &str, path: &str) -> bool {
    if host != "github.com" {
        return false;
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    matches!(
        (segs.get(2), segs.get(3), segs.get(4)),
        (Some(&"releases"), Some(&"download"), _)
            | (Some(&"releases"), Some(&"latest"), Some(&"download"))
    )
}

/// 镜像链归属：请求 host → 实际内容 host 的专属链（纯 URL 形状判定）。
pub(in crate::server::mitm) fn mirror_chain_host<'a>(host: &'a str, path: &'a str) -> &'a str {
    if is_release_asset_path(host, path) {
        "release-assets.githubusercontent.com"
    } else {
        host
    }
}

/// 单镜像取响应并校验。
pub(super) async fn mirror_do(
    req: hyper::Request<BoxBody>,
    mirror: &str,
    log: &LogFn,
) -> Result<hyper::Response<BoxBody>, String> {
    let had_range = req.headers().get("range").is_some();
    let client = upstream::mirror_client(log);
    let timed = tokio::time::timeout(wire::MIRROR_HEAD_TIMEOUT, client.request(req));
    let resp = match timed.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("镜像响应头预算超时".to_string()),
    };
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    wire::validate_mirror_response(had_range, resp.status().as_u16(), ct)
        .map_err(|e| format!("{mirror} {e}"))?;
    let (parts, body) = resp.into_parts();
    let body = BoxBody::new(http_body_util::BodyExt::map_err(
        body,
        std::io::Error::other,
    ));
    Ok(hyper::Response::from_parts(parts, body))
}

/// 镜像 URL：按模板填占位符（{mirror}/{url}/{url_enc}/{owner}/{repo}/{ref}/{path}），无模板走前缀拼接。
/// 发报员的跟跳发报要问它。
pub(super) fn mirror_url(mirror: &str, orig_url: &str) -> String {
    let tpl = crate::settings::mirror_template(mirror);
    if tpl.is_empty() {
        return format!("{mirror}/{}", url_for_suffix(orig_url));
    }
    fill_template(tpl, mirror, orig_url)
}

/// 拼到镜像路径后的原链接：带 query 先编码，否则签名参数被镜像吞成自己的 query 而 404。
fn url_for_suffix(orig_url: &str) -> String {
    if orig_url.contains('?') {
        utf8_percent_encode(orig_url, UNRESERVED_SET).to_string()
    } else {
        orig_url.to_string()
    }
}

/// {url_enc} 转义集：字母数字与 . - _ ~ 之外全转义(RFC 3986 unreserved)。
const UNRESERVED_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// 填模板：把原链接拆段（scheme://host/seg0/seg1/seg2/rest…）逐占位符替换。
fn fill_template(tpl: String, mirror: &str, orig_url: &str) -> String {
    let after_scheme = orig_url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(orig_url);
    let (_, path) = after_scheme.split_once('/').unwrap_or((after_scheme, ""));
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let owner = segs.first().copied().unwrap_or("");
    let repo = segs.get(1).copied().unwrap_or("");
    let reference = segs.get(2).copied().unwrap_or("");
    let path_rest = if segs.len() > 3 {
        segs[3..].join("/")
    } else {
        String::new()
    };
    // {url} 同口径：带 query 就编码（缘由见 url_for_suffix）。
    let url_value = url_for_suffix(orig_url);
    let mut out = tpl
        .replace("{mirror}", mirror)
        .replace("{url}", &url_value)
        .replace("{owner}", owner)
        .replace("{repo}", repo)
        .replace("{ref}", reference)
        .replace("{path}", &path_rest);
    if out.contains("{url_enc}") {
        out = out.replace(
            "{url_enc}",
            &utf8_percent_encode(orig_url, UNRESERVED_SET).to_string(),
        );
    }
    out
}

/// 用法试探：样本套已知用法并发真拉，首个命中模板存档；样本用 README、不带 Range。
pub(crate) async fn discover_template(mirror: &str, log: &LogFn) -> Result<String, String> {
    const SAMPLE: &str =
        "https://raw.githubusercontent.com/zhidian-cmd/gitport-github/main/README.md";
    const USAGE_TEMPLATES: &[&str] = &[
        "{mirror}/{url}",
        "{mirror}/{url_enc}",
        "{mirror}/?url={url}",
        "{mirror}/?url={url_enc}",
        "{mirror}/gh/{owner}/{repo}@{ref}/{path}",
    ];
    (log)(&format!(
        "[镜像] {mirror} 用法试探开始({} 种已知用法, 并发)",
        USAGE_TEMPLATES.len()
    ));
    let probes = USAGE_TEMPLATES.iter().map(|tpl| async move {
        let url = fill_template((*tpl).to_string(), mirror, SAMPLE);
        let mut verdict = String::new();
        match hyper::Request::builder()
            .method(http::Method::GET)
            .uri(&url)
            .header(http::header::USER_AGENT, MIRROR_UA)
            .body(protocol::empty_body())
        {
            Err(e) => verdict = format!("请求构造失败: {e}"),
            Ok(req) => match mirror_do(req, mirror, log).await {
                Err(e) => verdict = format!("拉取失败: {e}"),
                Ok(resp) => {
                    let status = resp.status();
                    let html = resp
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|t| t.contains("text/html"));
                    if !matches!(
                        status,
                        http::StatusCode::OK | http::StatusCode::PARTIAL_CONTENT
                    ) {
                        verdict = format!("状态 {status}");
                    } else if html {
                        verdict = "响应是 HTML(挑战/错误页)".to_string();
                    } else {
                        let mut body = resp.into_body();
                        let mut n = 0usize;
                        loop {
                            match http_body_util::BodyExt::frame(&mut body).await {
                                Some(Ok(f)) => {
                                    n += f.data_ref().map(|d| d.len()).unwrap_or(0);
                                }
                                Some(Err(e)) => {
                                    verdict = format!("体流错误: {e}");
                                    break;
                                }
                                None => {
                                    if n == 0 {
                                        verdict = "响应体为空(0B EOF)".to_string();
                                    }
                                    break;
                                }
                            }
                            if n >= 16 {
                                break;
                            }
                        }
                        if verdict.is_empty() && n < 16 {
                            verdict = format!("数据只收到 {n}B");
                        }
                    }
                }
            },
        }
        (*tpl, verdict)
    });
    let results = futures_util::future::join_all(probes).await;
    for (tpl, verdict) in &results {
        if verdict.is_empty() {
            (log)(&format!("[镜像] {mirror} 用法试探命中: {tpl}"));
            return Ok((*tpl).to_string());
        }
        (log)(&format!("[镜像] {mirror} 模式 {tpl} 不符: {verdict}"));
    }
    Err("试遍已知用法都不匹配".to_string())
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/mirror.rs"]
mod tests;
