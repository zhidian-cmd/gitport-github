//! 镜像通道机器人：镜像的一切只归这里——URL 模板/占位符填充、请求构造
//! （剥身份头、注入镜像 UA）、单镜像取响应（响应头预算 5s、体流式、206 刀口
//! 校验）、旧链 chain_fetch 链序竞速（普通流量的镜像链 + 直连链尾兜底）、
//! 用法试探、失败降权与熔断。镜像请求一律经 mirror_client 连接池复用 h2。
//!
//! （原住 download/crew.rs；下载系统已推倒为 download.rs 镜像竞速直通，
//! 通道池账本/ECT 排序/探片特判随引擎一并删除，这里只余普通流量链路。）
use crate::server::mitm::path_of;
use crate::server::mitm::quiet;
use crate::server::upstream;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream::BROWSER_UA as MIRROR_UA;
use crate::util::LogFn;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::time::{Duration, Instant};

/// 镜像响应头预算 5s，体流式。
const MIRROR_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// 硬镜像链限前 5 家（大文件域不限）。
const MIRROR_CHAIN_CAP: usize = 5;

/// 通道记账键的直连腿类型（mod.rs 组装直连腿注入 chain_fetch）。
pub(in crate::server::mitm) type DirectLeg<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<hyper::Response<BoxBody>, String>> + Send + 'a>,
>;

/// 直连候选在候选名单里的标识（仅作身份比较与日志）。
fn direct_key(chain_host: &str) -> String {
    format!("direct/{chain_host}")
}

/// 硬镜像链限长：大文件域用全链，其余限 5 家。
pub(in crate::server::mitm) fn mirror_chain_cap(host: &str) -> Option<usize> {
    (!crate::pool::route::is_big_file_host(host)).then_some(MIRROR_CHAIN_CAP)
}

fn walk_order(chain_len: usize, start: usize, limit: usize) -> Vec<usize> {
    if chain_len == 0 {
        return Vec::new();
    }
    (0..chain_len)
        .map(|i| (start + i) % chain_len)
        .take(limit)
        .collect()
}

/// 非 3xx、非 HTML；带 Range 必须 206，304 放行。
pub(in crate::server::mitm) fn validate_mirror_response(
    had_range: bool,
    status: u16,
    content_type: &str,
) -> Result<(), String> {
    if status == 304 {
        return Ok(());
    }
    let ct = content_type.to_lowercase();
    if had_range && status != 206 {
        return Err(format!("状态 {status}(请求带 Range, 未回 206)"));
    }
    if status >= 300 || ct.contains("text/html") {
        return Err(format!("状态 {status}"));
    }
    Ok(())
}

/// Range 头解析（单区间）：多区间/畸形 → None。
fn parse_range(range: Option<&str>) -> Option<(u64, Option<u64>)> {
    let spec = range?.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None; // 多区间是 multipart/byteranges，不伺候
    }
    let (a, b) = spec.trim().split_once('-')?;
    let a: u64 = a.trim().parse().ok()?;
    let b = match b.trim() {
        "" => None,
        s => Some(s.parse::<u64>().ok()?),
    };
    Some((a, b))
}

/// 取 Content-Range 的区间部分（空格或 "bytes=" 写法）。
fn range_span(v: Option<&str>) -> Option<&str> {
    let s = v?.trim();
    s.strip_prefix("bytes ")
        .or_else(|| s.strip_prefix("bytes="))?
        .split('/')
        .next()
}

/// 本段起点；206 起点必须匹配，否则字节错位。
fn content_range_start(v: Option<&str>) -> Option<u64> {
    range_span(v)?.split('-').next()?.trim().parse().ok()
}

/// 206 起点校验：不匹配当失败换下一家。
fn check_segment_start(v: Option<&str>, start: u64) -> Result<(), String> {
    match content_range_start(v) {
        Some(got) if got == start => Ok(()),
        Some(got) => Err(format!("206 起点不符: 要 {start}, 拿到 {got}")),
        None => Err("206 缺 Content-Range".to_string()),
    }
}

/// 单流 206 必须对得上请求刀口：错位或未带 Range 却回 206 视为该家失败。
pub(in crate::server::mitm) fn stream_start_mismatch(
    req_range: Option<&str>,
    resp: &hyper::Response<BoxBody>,
) -> Option<String> {
    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
        return None; // 200/304 等照旧走各自校验
    }
    // 整包 GET 回 206 按该家失败处理（静默截断）。
    let Some(range) = req_range else {
        return Some("未请求 Range 却回 206".to_string());
    };
    let want = parse_range(Some(range)).map(|(a, _)| a)?;
    let cr = resp.headers().get("content-range").and_then(|v| v.to_str().ok());
    check_segment_start(cr, want).err()
}

pub(in crate::server::mitm) fn mirror_request(
    out: &hyper::Request<BoxBody>,
    mirror: &str,
    orig_url: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    request_for_url(out, &mirror_url(mirror, orig_url))
}

/// 按 URL 构造上游请求：剥身份头/代理头、注入镜像 UA（跟跳与镜像共用）。
pub(in crate::server::mitm) fn request_for_url(
    out: &hyper::Request<BoxBody>,
    url: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut builder = hyper::Request::builder().method(out.method()).uri(url);
    for (k, v) in out.headers() {
        let low = k.as_str().to_lowercase();
        if upstream::is_hop_by_hop(&low)
            || matches!(
                low.as_str(),
                "cookie"
                    | "authorization"
                    | "proxy-authorization"
                    | "host"
                    | "referer"
                    | "user-agent"
            )
        {
            continue;
        }
        builder = builder.header(k, v);
    }
    // 统一注入镜像 UA，防追加出两个 UA。
    builder = builder.header(
        http::header::USER_AGENT,
        http::HeaderValue::from_static(MIRROR_UA),
    );
    builder
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())
}

/// 单镜像取响应（响应头预算 5s，体流式）。
pub(in crate::server::mitm) async fn mirror_do(
    req: hyper::Request<BoxBody>,
    mirror: &str,
    log: &LogFn,
) -> Result<hyper::Response<BoxBody>, String> {
    let had_range = req.headers().get("range").is_some();
    let client = upstream::mirror_client(log);
    let timed = tokio::time::timeout(MIRROR_HEAD_TIMEOUT, client.request(req));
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
    validate_mirror_response(had_range, resp.status().as_u16(), ct)
        .map_err(|e| format!("{mirror} {e}"))?;
    let (parts, body) = resp.into_parts();
    let body = BoxBody::new(http_body_util::BodyExt::map_err(
        body,
        std::io::Error::other,
    ));
    Ok(hyper::Response::from_parts(parts, body))
}

/// 镜像链 + 直连链尾兜底的单流链路（普通流量）：链序起轮逐家试，
/// 直连候选若被限长窗口错过则追加为最后一棒；全部耗尽置链上熔断。
/// 剥身份头；206 刀口不符按该家失败换下一家。
pub(in crate::server::mitm) async fn chain_fetch(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    direct: DirectLeg<'_>,
) -> Result<hyper::Response<BoxBody>, String> {
    let orig_url = format!(
        "https://{host}{}",
        out.uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_default()
    );
    let path = path_of(out.uri());
    // release 附件走专属链；URL 仍用原 host。
    let chain_host = crate::pool::route::mirror_chain_host(host, &path);
    if chain_host != host && quiet::first_time("chain", host) {
        (log)(&format!(
            "[镜像] {host}{path} 归属链 {chain_host}（不用 {host} 自己的链）"
        ));
    }
    let range = out.headers().get("range").and_then(|v| v.to_str().ok());
    let cond = out
        .headers()
        .get("if-none-match")
        .or_else(|| out.headers().get("if-modified-since"))
        .and_then(|v| v.to_str().ok());
    if let Some(r) = range.filter(|_| quiet::first_time("range", host)) {
        (log)(&format!("[镜像] {host}{path} 客户端 Range: {r}"));
    }
    if let Some(c) = cond {
        (log)(&format!("[镜像] {host}{path} 客户端条件请求: {c}"));
    }
    // 下载全走镜像(含带 token/签名 URL)；镜像请求不携带身份头。
    let chain = crate::pool::mirror_chain(&chain_host);
    // 熔断只拦有镜像候选的请求：零镜像时直连独走。
    if !chain.is_empty() && crate::pool::MIRROR_BREAKER.open(&chain_host) {
        return Err(format!("{host} 镜像链熔断中(60s 内快速失败)"));
    }
    let dkey = direct_key(&chain_host);
    let mut candidates: Vec<String> = chain.clone();
    candidates.push(dkey.clone());
    let limit = mirror_chain_cap(&chain_host)
        .unwrap_or(candidates.len())
        .min(candidates.len());
    let mut order = walk_order(candidates.len(), 0, limit);
    // 限长窗口没轮到直连时追加为最后一棒。
    let direct_idx = candidates.len() - 1;
    if !order.contains(&direct_idx) {
        order.push(direct_idx);
    }
    let mut direct = direct;
    for i in order {
        let m = candidates[i].as_str();
        // 直连候选：拨号/游标/连接池包装在 fetch future 内(mod.rs 组装)。
        if m == dkey {
            let t0 = Instant::now();
            match direct.as_mut().await {
                Ok(mut resp) => {
                    resp.extensions_mut().insert("direct");
                    (log)(&format!(
                        "[直连] {host}{path} 链尾兜底({}ms)",
                        t0.elapsed().as_millis()
                    ));
                    crate::pool::MIRROR_BREAKER.clear(&chain_host);
                    return Ok(resp);
                }
                Err(e) => {
                    (log)(&format!(
                        "[直连] {host}{path} 失败({e}, {}ms), 链内下一个",
                        t0.elapsed().as_millis()
                    ));
                    continue;
                }
            }
        }
        let req = match mirror_request(out, m, &orig_url) {
            Ok(r) => r,
            Err(e) => {
                (log)(&format!("[镜像] {host} {m} 请求构造失败({e}), 链内下一个"));
                continue;
            }
        };
        let t0 = Instant::now();
        // 请求的 Range 先抽出（mirror_do 会拿走 req）供 206 刀口校验。
        let req_range = req
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match mirror_do(req, m, log).await {
            Ok(resp) => {
                // 单流 206 刀口校验：错位回包按该家失败处理。
                if let Some(e) = stream_start_mismatch(req_range.as_deref(), &resp) {
                    (log)(&format!(
                        "[镜像] {host}{path} {m} 刀口不符({e}), 链内下一个"
                    ));
                    continue;
                }
                // 仅首次用这家/换链/头过慢(>800ms)时记日志。
                let first = quiet::first_time("mirror", m);
                let rotated = quiet::mirror_rotated(&chain_host, m);
                let ms = t0.elapsed().as_millis();
                if first || rotated || ms > 800 {
                    (log)(&format!(
                        "[镜像] {host}{path} via {m} (链位 {}/{len}, 头 {ms}ms)",
                        i + 1,
                        len = chain.len(),
                    ));
                }
                crate::pool::MIRROR_BREAKER.clear(&chain_host);
                let (mut parts, body) = resp.into_parts();
                parts.extensions.insert("mirror");
                return Ok(hyper::Response::from_parts(
                    parts,
                    body,
                ));
            }
            Err(e) => {
                (log)(&format!(
                    "[镜像] {host} {m} 失败({e}, {}ms), 链内下一个",
                    t0.elapsed().as_millis()
                ));
            }
        }
    }
    // 纯直连耗尽(零镜像)不给链上熔断。
    if !chain.is_empty() {
        crate::pool::MIRROR_BREAKER.set(&chain_host);
    }
    Err(format!("{host} 镜像链全灭({chain_host} 候选 {limit} 个)"))
}

/// 镜像 URL：剥身份头、注入镜像 UA；占位符 {mirror}/{url}/{url_enc}/{owner}/{repo}/{ref}/{path}，无模板走前缀拼接。
fn mirror_url(mirror: &str, orig_url: &str) -> String {
    let tpl = crate::settings::mirror_template(mirror);
    if tpl.is_empty() {
        return format!("{mirror}/{}", url_for_suffix(orig_url));
    }
    fill_template(tpl, mirror, orig_url)
}

/// 拼到镜像路径后的原链接：带 query 时必须先编码。
/// 否则 `?sp=...&sig=...` 会被镜像站当成它自己的 query，转发路径只剩 `?` 之前，
/// release-assets 这类签名 URL 就会 404。无 query 的普通 release 路径保持原样。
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
    // {url} 也走同一口径：带 query 就编码，否则镜像会把签名参数吞成自己的 query。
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
    // 并发拉极小样本，按声明序取首个命中。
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
                                    // 体流错误与 EOF 分开处理。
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
#[path = "../../../tests/server/mitm/crew.rs"]
mod tests;
