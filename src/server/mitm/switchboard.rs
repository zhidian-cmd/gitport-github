//! 总机：URL 级分诊单点，进门判一次即分流——下载转交/缓存门/直连。
//! 缓存分诊（首页骨架/库存直答/分片）全在 cache::take 的 cache.get 里。
use super::super::upstream::{empty_body, BoxBody, REQUEST_BUDGET};
use super::super::upstream::{stream_on, ERR_BUDGET_TIMEOUT};
use super::{cache, gh_defuse, mitm_unavailable, path_of, quiet, UpstreamInfo};
use crate::pool;
use crate::util::LogFn;
use bytes::Bytes;
use http::{Method, StatusCode};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 简单请求判定：GET/HEAD 才有缓存语义。
fn is_simple(method: &Method) -> bool {
    matches!(method, &Method::GET | &Method::HEAD)
}

/// 遥测名单：命中不转发，本地直接 204。
pub(in crate::server::mitm) fn is_telemetry(host: &str, path: &str) -> bool {
    host == "collector.github.com"
        || host == "alive.github.com"
        || host == "ads.pixiv.net"
        || (host == "api.github.com" && path.starts_with("/_private/browser/"))
}

/// 转交资格：github 发布下载路径、发布资产两域、codeload 压缩包。
fn dl_takes(host: &str, path: &str) -> bool {
    let h = host.to_ascii_lowercase();
    if matches!(
        h.as_str(),
        "release-assets.githubusercontent.com"
            | "objects.githubusercontent.com"
            | "codeload.github.com"
    ) {
        return true;
    }
    h == "github.com" && path.contains("/releases/download/")
}

/// 缓存门的行限定：进缓存前各行自己的路径要求（进门判一次即分流——
/// 注定不缓存的请求直接去直连，不进缓存绕一圈）。
/// github.com 首页行要恰好 `/`；viewscreen 行要资产后缀（与类型门 js/css/font 对得上）；
/// 其余行全域。
fn cache_row_open(host: &str, path: &str) -> bool {
    if host == "github.com" {
        return path == "/" || path.is_empty();
    }
    if host == "viewscreen.githubusercontent.com" {
        const ASSET_SUFFIXES: &[&str] =
            &[".js", ".mjs", ".css", ".woff", ".woff2", ".ttf", ".otf"];
        let p = path.split('?').next().unwrap_or("");
        let lower = p.to_ascii_lowercase();
        return ASSET_SUFFIXES.iter().any(|e| lower.ends_with(e));
    }
    true
}

/// 全路由分诊：Ok = (响应, 真路由名)，包装交调用方；Err = 最终应答。
pub(super) async fn dispatch(
    log: &LogFn,
    req: &hyper::Request<hyper::body::Incoming>,
    out_body: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    info: &UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<
    (axum::response::Response<BoxBody>, &'static str),
    axum::response::Response<BoxBody>,
> {
    // 近路零：前端遥测吞掉，直接 204（体已被缓冲读干，无需排干）。
    if is_telemetry(host, path) {
        let resp = hyper::Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(empty_body())
            .unwrap();
        return Ok((resp, "telemetry"));
    }
    // 转交下载器：GET 且无 Range 的发布资产/仓库压缩包 → 孤岛下载器落盘。
    // 忙碌/未配目录/启动失败 → 原路 get_direct；popup 开 302 去工作台下载页，关 204 静默。
    if req.method() == Method::GET && !req.headers().contains_key("range") && dl_takes(host, path) {
        let url = format!(
            "https://{}{}",
            host,
            req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or(path)
        );
        let save_dir = crate::settings::download_path();
        if !save_dir.is_empty()
            && crate::server::mitm::download::start(url.clone(), save_dir, log.clone(), true)
                .is_ok()
        {
            (log)(&format!("[下载器] 浏览器下载转交: {url}"));
            if crate::settings::download_popup() {
                // 弹窗=唤起托盘里的 GitPort 窗口并切到下载页；浏览器侧保持静默(204)。
                crate::desktop::show_download_via_proxy();
            }
            let resp = hyper::Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(empty_body())
                .unwrap();
            return Ok((resp, "dlhandoff"));
        }
        // 下载器忙/未配目录：继续走下面的直连，浏览器照常下载。
    }
    // 缓存门：GET、不带 Range、不带 no-cache（强刷绕过缓存——现状规则），
    // 且过各行的路径限定（判定单点 cache::gate_open + 上面的 cache_row_open）。
    // 总机把这次请求的上游形态（out_body/info/replay）一并交给取：随请求行（首页）未命中时，
    // 取借这条直连腿自己拉（含风控重试），总机的直连腿不再重复走；别的行忽略它。
    if cache::gate_open(req.method(), req.headers()) && cache_row_open(host, path) {
        match cache::take::get(log, req, out_body, host, path, info, replay).await {
            Some(Ok((resp, route))) => return Ok((resp, route)),
            Some(Err(bail)) => return Err(bail),
            None => {}
        }
    }
    // 直连腿：与随请求行同一条腿（get_direct + 风控页重试 + 兜底页）。
    let resp = direct_full(log, req, out_body, host, path, info, replay).await;
    resp.map(|r| (r, "direct"))
}

/// 直连腿全套：get_direct（通道/重试/记账）+ 风控页 gh_defuse 重试 + 兜底页。
/// 总机直连腿与缓存门随请求行（首页）共用同一条腿，保证行为一致。
#[allow(clippy::too_many_arguments)]
pub(super) async fn direct_full(
    log: &LogFn,
    req: &hyper::Request<hyper::body::Incoming>,
    out_body: &hyper::Request<BoxBody>,
    host: &str,
    path: &str,
    info: &UpstreamInfo,
    replay: &Option<Bytes>,
) -> Result<
    axum::response::Response<BoxBody>,
    axum::response::Response<BoxBody>,
> {
    let mut resp = match get_direct(log, out_body, host, info, replay).await {
        Ok(r) => r,
        Err(e) => {
            (log)(&format!("[MITM] {host}{path} 上游失败: {e}"));
            // 受管域全在表内，系统 DNS 解不出新信息还可能给污染 IP——不问 DNS，直接兜底页。
            return Err(mitm_unavailable(
                req,
                host,
                "直连不可用, 疑似封锁窗口期, 代理正在按表自动重试。",
            ));
        }
    };
    // 风控页：4xx/5xx 先试 gh_defuse 重放。
    if is_simple(out_body.method())
        && (host == "github.com" || host == "api.github.com")
        && resp.status().as_u16() >= 400
    {
        match gh_defuse(log, host, info, out_body, replay).await {
            Ok(r) => resp = r,
            Err(e) => {
                (log)(&format!("[MITM] {host}{path} 风控页重试也失败: {e}"));
                return Err(mitm_unavailable(
                    req,
                    host,
                    "全部边缘均返回风控拦截页, 代理正在按表自动重试。",
                ));
            }
        }
    }
    Ok(resp)
}

const SESSION_REQUEST_BUDGET: Duration = Duration::from_millis(2500); // 会话域响应头预算

/// 响应头预算按 host 分类：静态/其他 2s（REQUEST_BUDGET），会话域 2.5s。
/// （viewscreen 的直答不再走 get_direct——存函数自取通道自管 30s 停滞界。）
fn request_budget(host: &str) -> Duration {
    if crate::robot::host_class(host) == crate::robot::HostClass::Session {
        SESSION_REQUEST_BUDGET
    } else {
        REQUEST_BUDGET
    }
}

/// 复用失败分断链（连接已没）与超时（对端不答，烧满预算）；不可混为一谈。
pub(super) fn reuse_failure_text(why: &str, budget: Duration) -> String {
    if why == ERR_BUDGET_TIMEOUT {
        format!("响应超时({}s) 放弃复用", budget.as_secs())
    } else {
        format!("连接已断({why})")
    }
}

/// 复用失败首条立刻留痕，之后每 60s 汇总一行（次数/超时/断开/最近 IP）。
fn note_reuse_failure(log: &LogFn, host: &str, ip: &str, why: &str, budget: Duration) {
    struct Acc {
        n: u32,
        timeouts: u32,
        last_ip: String,
        last_text: String,
        since: std::time::Instant,
    }
    static ACC: std::sync::OnceLock<Mutex<std::collections::HashMap<String, Acc>>> =
        std::sync::OnceLock::new();

    let timeout = why == ERR_BUDGET_TIMEOUT;
    let text = reuse_failure_text(why, budget);
    let mut g = ACC
        .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if g.len() >= 128 {
        g.clear();
    }
    let e = g.entry(host.to_string()).or_insert_with(|| Acc {
        n: 0,
        timeouts: 0,
        last_ip: String::new(),
        last_text: String::new(),
        since: std::time::Instant::now(),
    });
    e.n += 1;
    if timeout {
        e.timeouts += 1;
    }
    e.last_ip = ip.to_string();
    e.last_text = text.clone();

    if e.n == 1 {
        (log)(&format!("[MITM] {host} 复用失败({text}), IP {ip}, 重新建连"));
        return;
    }
    if e.since.elapsed() >= Duration::from_secs(60) {
        let (n, t, last_ip, last_text) = (e.n, e.timeouts, e.last_ip.clone(), e.last_text.clone());
        (log)(&format!(
            "[MITM] {host} 60s 内复用失败 {n} 次(超时 {t} / 断开 {}), 最近: {last_text}, IP {last_ip}",
            n - t
        ));
        e.n = 0;
        e.timeouts = 0;
        e.since = std::time::Instant::now();
    }
}

/// 直连腿：发请求与记账。重试名额按通道算：复用失败给一次重试，新通道首流失败
/// 再给一次（失败 IP 已被记账暂缓，串发自动换下一个候选）；三个通道都败才认输。
pub(super) async fn get_direct(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    info: &UpstreamInfo,
    body: &Option<Bytes>,
) -> Result<hyper::Response<BoxBody>, String> {
    let path = path_of(out.uri());
    let budget = request_budget(host);
    let (mut up, mut fresh) = pool::get_or_build(host, log).await?;
    let mut retried = false;
    let mut fresh_retried = false;
    loop {
        match stream_on(&up, out, body, budget).await {
            Ok((resp, ms)) => {
                let id = up.id;
                let ip = up.ip.clone();
                // 421：该 IP 不服务此域名，拆通道换下一条。
                if resp.status() == StatusCode::MISDIRECTED_REQUEST {
                    crate::pool::ledger::drop_h2_id(&ip, id);
                    (log)(&format!("[MITM] {host} <- {ip} 被拒(421), 换下一个"));
                    if retried {
                        return Err("421 边缘连续拒绝".to_string());
                    }
                    retried = true;
                    (up, fresh) = pool::get_or_build(host, log).await?;
                    continue;
                }
                *info.lock().unwrap() = ip.clone();
                // 成功只清短冷却，洗不掉风控冷却。
                pool::cursor_note(host, &ip, true);
                if fresh {
                    (log)(&format!("[上游] {host}{path} 新连接 {ip}, {ms}ms"));
                } else {
                    quiet::note_reuse(log, host, &ip, ms);
                }
                return Ok(meter_body(log, host, &ip, resp));
            }
            Err(e) => {
                // 通道失败：摘通道+记账（新通道失败顺带暂缓该 IP，游标前移）。
                pool::report_failure(&up, host, fresh);
                if fresh {
                    (log)(&format!(
                        "[MITM] {host} 新连接 {} 失败({e}), 换一条重试",
                        up.ip
                    ));
                } else {
                    note_reuse_failure(log, host, &up.ip, &e, budget);
                }
                let quota_left = if fresh { !fresh_retried } else { !retried };
                if !quota_left {
                    return Err(e);
                }
                if fresh {
                    fresh_retried = true;
                } else {
                    retried = true;
                }
                (up, fresh) = pool::get_or_build(host, log).await?;
            }
        }
    }
}

/// 纯头响应判定：204/304/Content-Length: 0 没有数据阶段，不参与首字节等待与黑洞判定。
fn no_body_expected(resp: &hyper::Response<BoxBody>) -> bool {
    matches!(
        resp.status(),
        http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
    ) || resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        == Some("0")
}

/// 响应体计量 + 黑洞看门狗：头后 30s 无数据即记日志判黑；只标记不杀在途请求。
fn meter_body(
    log: &LogFn,
    host: &str,
    ip: &str,
    resp: hyper::Response<BoxBody>,
) -> hyper::Response<BoxBody> {
    struct WatchInner {
        log: LogFn,
        host: String,
        ip: String,
        /// 数据窗起点 = 第一个数据字节到达时刻。
        first_frame: std::sync::Mutex<Option<std::time::Instant>>,
    }
    impl WatchInner {
        fn on_frame(&self, _n: usize) {
            let mut g = self.first_frame.lock().unwrap();
            if g.is_none() {
                *g = Some(std::time::Instant::now());
            }
        }
    }
    let no_body = no_body_expected(&resp);
    let (parts, body) = resp.into_parts();
    let inner = Arc::new(WatchInner {
        log: log.clone(),
        host: host.to_string(),
        ip: ip.to_string(),
        first_frame: std::sync::Mutex::new(None),
    });
    // 持 Weak，体结束静默退出。
    if !no_body {
        let w = Arc::downgrade(&inner);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(
                crate::config::BLACKHOLE_FIRST_BYTE_MS,
            ))
            .await;
            // Weak 升级失败 = body 已正常结束。
            let Some(w) = w.upgrade() else {
                return;
            };
            if w.first_frame.lock().unwrap().is_some() {
                return; // 数据来了，非黑洞。
            }
            (w.log)(&format!(
                "[黑洞] {} {} 响应头后 {}ms 零数据",
                w.host,
                w.ip,
                crate::config::BLACKHOLE_FIRST_BYTE_MS
            ));
        });
    }
    // 闭包持有 inner，生命周期跟 body 走。
    let body = http_body_util::BodyExt::map_frame(body, move |frame| {
        if let Some(d) = frame.data_ref() {
            inner.on_frame(d.len());
        }
        frame
    });
    hyper::Response::from_parts(parts, BoxBody::new(body))
}

#[cfg(test)]
#[path = "../../tests/server/mitm/switchboard.rs"]
mod switchboard_tests;
