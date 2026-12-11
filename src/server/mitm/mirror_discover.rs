//! 镜像用法探测：webui 添加镜像时试探已知用法模板，首个命中存档。
//! 只依赖镜像客户端与 URL 模板拼装，不碰下载门/通道架。

use crate::server::upstream::{self, BROWSER_UA as MIRROR_UA};
use crate::util::LogFn;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

const UNRESERVED_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// 填模板：把原链接拆段（scheme://host/seg0/seg1/seg2/rest…）逐占位符替换。
/// 下载器也用这份（含 {url_enc}），与用法探测同一实现，避免两处漂移。
pub(crate) fn fill_template(tpl: String, mirror: &str, orig_url: &str) -> String {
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
    let mut out = tpl
        .replace("{mirror}", mirror)
        .replace("{url}", orig_url)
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
            .body(upstream::empty_body())
        {
            Err(e) => verdict = format!("请求构造失败: {e}"),
            Ok(req) => {
                match tokio::time::timeout(std::time::Duration::from_secs(8), async {
                    let host = req
                        .uri()
                        .host()
                        .unwrap_or_default()
                        .to_lowercase();
                    let tls = crate::robot::hands::dial_host_h1(&host)
                        .await
                        .map_err(|e| format!("镜像拨号失败: {e}"))?;
                    upstream::h1_send(crate::robot::hands::Dialed::Tls(tls), req).await
                })
                .await
                {
                    Err(_) => verdict = "响应头预算超时".to_string(),
                    Ok(resp) => {
                        let resp = match resp {
                            Ok(r) => r,
                            Err(e) => {
                                verdict = format!("拉取失败: {e}");
                                return (*tpl, verdict);
                            }
                        };
                        let status = resp.status();
                        let html = resp
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|t| t.contains("text/html"));
                        if !matches!(status, http::StatusCode::OK | http::StatusCode::PARTIAL_CONTENT) {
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
                                    None => break,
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
                }
            }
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
