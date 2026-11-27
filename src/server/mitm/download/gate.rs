//! 门：四类白名单判定 + 阶段①入口。只放行 release / codeload / 视频 / 图片的无 Range GET。
//! 其余请求（含所有带 Range）交回总机原链路；门内失败一律回退，不影响线上行为。
use super::pool as download_pool;
use crate::pool;
use crate::server::protocol::BoxBody;
use crate::util::LogFn;

/// 四类进门判定（与总机判据对齐，做防御性复核）。
///
/// - release：`is_big_file_host`（objects/release-assets）或 `/releases/download` 路径（`route.rs:527,532`）
/// - codeload：`codeload.github.com`
/// - 视频 / 图片：媒体 CDN（content-type 由 pool 探大小时复核，`direct_split.rs:47` 的媒体判据）
pub(crate) fn is_download_class(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    // release：大文件域 + release 下载路径
    if pool::route::is_big_file_host(&h) || is_release_download_path(&h, path) {
        return true;
    }
    // codeload 源码包
    if h == "codeload.github.com" {
        return true;
    }
    // 图片 / 视频媒体 CDN（头像 avatars 已知小文件，不在此列）
    matches!(
        h.as_str(),
        "user-images.githubusercontent.com"
            | "private-user-images.githubusercontent.com"
            | "media.githubusercontent.com"
            | "camo.githubusercontent.com"
    )
}

/// 片来源：外部下载器一段一请求自己拼；内部代理（浏览器拖动/视频）多片合并回一个区间。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Source {
    ExternalDownloader,
    InternalProxy,
}

/// 入站判定必须在 mirror_request 剥 UA 之前做：有 sec-fetch-* 即浏览器；CLI UA 即下载器。
/// 灰区（Mozilla 但无 sec-fetch / 未知 UA）按下载器单流处理，与现有行为一致。
pub(crate) fn source_of<B>(req: &hyper::Request<B>) -> Source {
    let h = req.headers();
    if h.contains_key("sec-fetch-mode")
        || h.contains_key("sec-fetch-dest")
        || h.contains_key("sec-fetch-site")
    {
        return Source::InternalProxy;
    }
    let ua = h
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ["curl/", "wget/", "aria2/", "git/", "go-http-client/", "python-requests/"]
        .iter()
        .any(|p| ua.starts_with(p))
    {
        return Source::ExternalDownloader;
    }
    Source::ExternalDownloader
}

/// 进门资格：四类 + GET；无 Range 走池/大文件派发，带 Range 走派发器（大小已知，不探）。
pub(crate) fn admissible(method: &http::Method, host: &str, path: &str) -> bool {
    method == http::Method::GET && is_download_class(host, path)
}

/// 阶段②门入口：四类 GET 统一分岔。
/// - 带 Range：大小从 Range 头已知，不探区间；闭区间才进派发器，开区间/单字节探片回原链路。
/// - 无 Range：先走阶段①池内 <4MB 闭环；≥4MB 探针取总长后切 32 片交派发器。
/// 任何一步失败都返回 None，交回总机原链路，不让请求吊死。
pub(crate) async fn enter(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    info: &super::super::UpstreamInfo,
) -> Option<hyper::Response<BoxBody>> {
    let path = super::super::path_of(out.uri());
    if !admissible(out.method(), host, &path) {
        return None;
    }
    let chain_host = crate::pool::route::mirror_chain_host(host, &path);
    if let Some(range) = out.headers().get(http::header::RANGE).and_then(|v| v.to_str().ok()) {
        let Some((base, Some(hi))) = super::super::merge::parse_range(Some(range)) else {
            return None; // 开区间/多区间：原链路单流
        };
        if hi < base || super::super::merge::is_probe_range(Some(range)) {
            return None;
        }
        return super::dispatcher::dispatch_range(
            log,
            out,
            host,
            &chain_host,
            base,
            hi - base + 1,
            source_of(out),
        )
        .await;
    }
    match download_pool::acquire_small(log, out, host, info).await {
        Ok(Some(resp)) => return Some(resp),
        Ok(None) => {}
        Err(e) => {
            (log)(&format!(
                "[下载池] {host}{path} 池内闭环失败({e}), 回原链路"
            ));
            return None;
        }
    }
    // 阶段①池闭环没接（≥4MB 或探测异常）：探针取总长，交阶段②派发器。
    let Some(total) = super::dispatcher::probe_total(log, out, host, 0).await else {
        return None;
    };
    if total < super::plan::ECT_THRESHOLD {
        return None;
    }
    super::dispatcher::dispatch_no_range(log, out, host, &chain_host, total).await
}

/// github.com /releases/download/... 与 /releases/latest/download/... 判据（与 route.rs:532 同）。
fn is_release_download_path(host: &str, path: &str) -> bool {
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
