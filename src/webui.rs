//! 管理界面：axum + 内嵌前端，REST API 驱动；本地管理面防护见 localGuard。
use crate::certgen::Authority;
use crate::config;
use crate::logger::Logger;
use crate::settings;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const INDEX_HTML: &str = include_str!("web/index.html");
const STYLE_CSS: &str = include_str!("web/style.css");
const APP_JS: &str = include_str!("web/app.js");
/// 部署教程截图（五步图，编译期内嵌 WebP q=75）。
const GUIDE_IMAGES: [&[u8]; 5] = [
    include_bytes!("web/guide/step1.webp"),
    include_bytes!("web/guide/step2.webp"),
    include_bytes!("web/guide/step3.webp"),
    include_bytes!("web/guide/step4.webp"),
    include_bytes!("web/guide/step5.webp"),
];

#[derive(Clone)]
pub struct App {
    pub logs: Arc<Logger>,
    pub ca: Option<Arc<Authority>>,
    pub dir: String, // exe 目录（CA 证书所在）
    pub version: &'static str,
}

impl App {
    /// LogFn 拼装的唯一出口。
    fn log_fn(&self) -> crate::util::LogFn {
        let logs = self.logs.clone();
        Arc::new(move |m: &str| logs.log(m))
    }
}

fn local_origin(o: &str) -> bool {
    let lower = o.to_lowercase();
    let o = lower.trim_end_matches('/');
    let port = config::webui_port();
    ["127.0.0.1", "localhost"].iter().any(|h| {
        let base = format!("http://{h}:{port}");
        o == base || o.starts_with(&format!("{base}/"))
    })
}

/// 写操作来源校验：浏览器必须同源，无 Origin/Referer 的本机脚本须显式带 `X-GitPort-Request: 1`。
fn same_site_write(headers: &HeaderMap) -> bool {
    if let Some(o) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        return local_origin(o);
    }
    if let Some(ref_uri) = headers.get("referer").and_then(|v| v.to_str().ok()) {
        return local_origin(ref_uri);
    }
    headers
        .get("x-gitport-request")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == "1")
        .unwrap_or(false)
}

async fn local_guard(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !matches!(
        crate::server::host_only(&host.to_lowercase()),
        "127.0.0.1" | "localhost"
    ) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    let m = req.method().clone();
    if m != Method::GET && m != Method::HEAD && !same_site_write(req.headers()) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    next.run(req).await
}

pub async fn serve(app: Arc<App>) -> Result<(), String> {
    let router = axum::Router::new()
        .route("/", axum::routing::get(index))
        .route("/style.css", axum::routing::get(style))
        .route("/app.js", axum::routing::get(app_js))
        .route("/guide/{file}", axum::routing::get(guide_img))
        .route("/proxy.pac", axum::routing::get(proxy_pac))
        .route("/api/status", axum::routing::get(api_status))
        .route("/api/logs", axum::routing::get(api_logs))
        .route("/api/logs/clear", axum::routing::post(api_logs_clear))
        .route("/api/mitm", axum::routing::post(api_mitm))
        .route("/api/settings", axum::routing::get(api_settings))
        .route(
            "/api/settings/autostart",
            axum::routing::post(api_autostart),
        )
        .route(
            "/api/settings/closeToTray",
            axum::routing::post(api_close_to_tray),
        )
        .route(
            "/api/settings/downloadPopup",
            axum::routing::post(api_download_popup),
        )
        .route(
            "/api/settings/downloadDoneHide",
            axum::routing::post(api_download_done_hide),
        )
        .route(
            "/api/settings/downloadThreads",
            axum::routing::post(api_download_threads),
        )
        .route(
            "/api/settings/workerMirrors",
            axum::routing::post(api_worker_mirrors),
        )
        .route(
            "/api/settings/githubPAC",
            axum::routing::post(api_github_pac),
        )
        .route("/api/show", axum::routing::post(api_show))
        .route(
            "/api/download/pick-folder",
            axum::routing::post(api_pick_folder),
        )
        .route("/api/download", axum::routing::post(api_download).get(api_download_status))
        .route(
            "/api/download/cancel",
            axum::routing::post(api_download_cancel),
        )
        .route(
            "/api/probe",
            axum::routing::get(api_probe_status).post(api_probe),
        )
        .with_state(app.clone())
        .layer(axum::middleware::from_fn(local_guard));
    let port = config::webui_port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("管理界面端口 {port} 绑定失败: {e}"))?;
    axum::serve(listener, router)
        .await
        .map_err(|e| format!("webui 服务退出: {e}"))
}

fn no_store(headers: &mut axum::http::HeaderMap) {
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));
}

fn write_json<T: Serialize>(v: &T) -> Response {
    let mut resp = axum::Json(v).into_response();
    no_store(resp.headers_mut());
    resp
}

/// API 应答样板收口：ok 空载荷 / err 带原因；带额外字段的仍手写 json!。
fn ok_json() -> Response {
    write_json(&serde_json::json!({"ok": true}))
}

fn err_json(e: impl Serialize) -> Response {
    write_json(&serde_json::json!({"ok": false, "error": e}))
}

async fn index() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert("cache-control", HeaderValue::from_static("no-cache"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    // CSP 锁 self；unsafe-inline 供内联脚本（第二道防护）。
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        "content-type",
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (headers, INDEX_HTML).into_response()
}

/// 静态资源统一响应：no-cache + mime 覆盖。
fn static_asset<T: axum::response::IntoResponse>(body: T, mime: &'static str) -> Response {
    let mut resp = body.into_response();
    let h = resp.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-cache"));
    h.insert("content-type", HeaderValue::from_static(mime));
    resp
}

async fn style() -> Response {
    static_asset(STYLE_CSS, "text/css; charset=utf-8")
}

async fn app_js() -> Response {
    static_asset(APP_JS, "application/javascript; charset=utf-8")
}

/// /guide/stepN.webp → GUIDE_IMAGES[n-1]；其余 404。
async fn guide_img(Path(file): Path<String>) -> Response {
    let n = file
        .strip_prefix("step")
        .and_then(|s| s.strip_suffix(".webp"))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=GUIDE_IMAGES.len()).contains(n));
    match n {
        Some(n) => static_asset(GUIDE_IMAGES[n - 1], "image/webp"),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}
/// 分流 PAC：host 名单来自路由表；统计信标拉黑（DNS 污染域直连挂死拖页面，命中回必败代理秒死）。
const PAC_BLOCKED: &[&str] = &["google-analytics.com", "analytics.google.com"];

fn pac_script() -> String {
    let proxy_hosts = crate::robot::route::pac_lists();
    let domains = if settings::github_pac() {
        proxy_hosts
    } else {
        Vec::new()
    };
    let proxy = format!("PROXY 127.0.0.1:{}", config::proxy_port());
    let list = domains
        .iter()
        .map(|d| format!("'{d}'"))
        .collect::<Vec<_>>()
        .join(",");
    let block_list = PAC_BLOCKED
        .iter()
        .map(|d| format!("'{d}'"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "// GitPort GitHub 分流 PAC —— 由工作台按开关动态生成, 勿手改\n\
function FindProxyForURL(url, host) {{\n\
  var h = (host + '').toLowerCase();\n\
  var bl = [{block_list}];\n\
  for (var i = 0; i < bl.length; i++) {{\n\
    var d = bl[i];\n\
    if (h === d || (h.length > d.length && h.lastIndexOf('.' + d) === h.length - d.length - 1)) return 'PROXY 127.0.0.1:9';\n\
  }}\n\
  if (fpMatch(h)) return '{proxy}; DIRECT';\n\
  return 'DIRECT';\n\
}}\n\
function fpMatch(h) {{\n\
  var l = [{list}];\n\
  for (var i = 0; i < l.length; i++) {{\n\
    var d = l[i];\n\
    if (h === d) return true;\n\
    if (h.length > d.length && h.lastIndexOf('.' + d) === h.length - d.length - 1) return true;\n\
  }}\n\
  return false;\n\
}}\n"
    )
}

async fn proxy_pac() -> Response {
    (
        [
            ("content-type", "application/x-ns-proxy-autoconfig"),
            ("cache-control", "no-cache"),
        ],
        pac_script(),
    )
        .into_response()
}

#[derive(Serialize)]
// 键名 camelCase。
#[serde(rename_all = "camelCase")]
struct StatusResp {
    version: String,
    running: bool,
    port: u16,
    mitm: bool,
    domain_count: usize,
    /// 路由种子展开后的具体 IP 总数。
    pool_total: usize,
}

async fn api_status(State(st): State<Arc<App>>) -> Response {
    let domain_count = crate::robot::route::route_count();
    let pool_total: usize = crate::robot::route::ip_count();
    write_json(&StatusResp {
        version: st.version.to_string(),
        running: crate::server::running(),
        port: config::proxy_port(),
        mitm: settings::mitm(),
        domain_count,
        pool_total,
    })
}

async fn api_probe_status() -> Response {
    write_json(&serde_json::json!({
        "running": crate::robot::probe::PROBE_RUNNING.load(std::sync::atomic::Ordering::SeqCst),
        "report": crate::robot::probe::probe_report(),
    }))
}

async fn api_probe(State(st): State<Arc<App>>) -> Response {
    let log = st.log_fn();
    if !crate::robot::probe::probe_begin() {
        return (
            [
                ("content-type", "text/plain; charset=utf-8"),
                ("cache-control", "no-store"),
            ],
            "IP 测速已在后台进行中，请等当前测速结束（进度见运行日志页）".to_string(),
        )
            .into_response();
    }
    tokio::spawn(async move {
        // 护栏：panic/提前返回也复位"进行中"标志。
        let _done = crate::robot::probe::ProbeGuard;
        let report = crate::robot::probe::probe_serial_domains(&log).await;
        crate::robot::probe::set_probe_report(Some(report));
    });
    (
        [
            ("content-type", "text/plain; charset=utf-8"),
            ("cache-control", "no-store"),
        ],
        "IP 串发测速已在后台开始：逐 IP 串发建通道（建完即断），建连耗时写入排序基线并清空游标。\
             进度与结果见「运行日志」页，关闭窗口进托盘不影响任务。"
            .to_string(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct LogsQuery {
    after: Option<u64>,
}

async fn api_logs(State(st): State<Arc<App>>, Query(q): Query<LogsQuery>) -> Response {
    let after = q.after.unwrap_or(0);
    let (raw, latest) = st.logs.since(after);
    let logs: Vec<[serde_json::Value; 2]> = raw
        .into_iter()
        .map(|(seq, line)| {
            [
                serde_json::Value::from(seq),
                serde_json::Value::String(line),
            ]
        })
        .collect();
    write_json(&serde_json::json!({ "logs": logs, "latest": latest }))
}

async fn api_logs_clear(State(st): State<Arc<App>>) -> Response {
    st.logs.clear();
    write_json(&serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
struct OnBody {
    on: bool,
}

#[derive(Deserialize)]
struct DownloadBody {
    url: String,
    path: String,
    /// 线程数（并发通道上限）；缺省/0 = 自动，不覆盖已存值。
    #[serde(default)]
    threads: Option<u32>,
}

/// 启动下载：URL + 本地保存路径 + 线程数交给孤岛下载器。
async fn api_download(
    State(st): State<Arc<App>>,
    axum::Json(body): axum::Json<DownloadBody>,
) -> Response {
    let url = body.url.trim().to_string();
    let path = body.path.trim().to_string();
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return err_json("URL 须以 http(s):// 开头");
    }
    if path.is_empty() {
        return err_json("请填写保存路径");
    }
    if let Some(t) = body.threads {
        let t = t.min(crate::server::mitm::download::MAX_K as u32);
        if let Err(e) = settings::set_download_threads(t) {
            return err_json(format!("线程数保存失败: {e}"));
        }
    }
    // 路径记忆：下次打开页面回填。
    if let Err(e) = settings::set_download_path(path.clone()) {
        return err_json(format!("保存路径记忆失败: {e}"));
    }
    match crate::server::mitm::download::start(url, path, st.log_fn(), false) {
        Ok(()) => ok_json(),
        Err(e) => err_json(e),
    }
}

/// 中途取消当前下载。
async fn api_download_cancel() -> Response {
    crate::server::mitm::download::cancel();
    ok_json()
}

/// 查下载进度。
async fn api_download_status(State(_st): State<Arc<App>>) -> Response {
    write_json(&crate::server::mitm::download::status())
}

#[derive(Deserialize)]
struct WorkerMirrorsBody {
    /// 完整镜像注册表清单（settings 持久化，download 建链直查）。
    mirrors: Vec<crate::settings::WorkerMirror>,
}

/// 整表保存镜像：新增项后台探测并保存模板/标红。
async fn api_worker_mirrors(
    State(st): State<Arc<App>>,
    axum::Json(body): axum::Json<WorkerMirrorsBody>,
) -> Response {
    match settings::set_worker_mirrors(body.mirrors) {
        Ok(added) => {
            // settings 只存；download 每次建链直查注册表，无需推送。
            let log = st.log_fn();
            for url in added {
                let log = log.clone();
                tokio::spawn(async move {
                    match crate::server::mitm::discover_template(&url, &log).await {
                        Ok(tpl) => {
                            settings::set_mirror_template(&url, tpl);
                            (log)(&format!("[镜像] {url} 用法已保存, 后续按模板使用"));
                        }
                        Err(e) => {
                            // 试探 best-effort：不删条目，标红可改可删。
                            (log)(&format!(
                                "[镜像] {url} {e}, 已标红(不进镜像链, 界面可改或删)"
                            ));
                            settings::set_mirror_invalid(&url, true);
                        }
                    }
                });
            }
            write_json(
                &serde_json::json!({"ok": true, "workerMirrors": settings::worker_mirrors()}),
            )
        }
        Err(e) => err_json(e),
    }
}

#[cfg(test)]
#[path = "tests/webui.rs"]
mod tests;

async fn api_mitm(State(st): State<Arc<App>>, axum::Json(body): axum::Json<OnBody>) -> Response {
    if body.on {
        if st.ca.is_none() {
            return err_json("CA 未初始化");
        }
        if let Err(e) = crate::certgen::install_ca(&st.dir) {
            return err_json(e);
        }
    }
    if let Err(e) = settings::set_mitm(body.on) {
        return err_json(e);
    }
    st.logs.log(&format!(
        "MITM 解密纠错已{}",
        if body.on {
            "开启(浏览器需重启一次生效)"
        } else {
            "关闭"
        }
    ));
    ok_json()
}

#[derive(Serialize)]
// 键名 camelCase。
#[serde(rename_all = "camelCase")]
struct SettingsResp {
    autostart: bool,
    close_to_tray: bool,
    #[serde(rename = "githubPAC")]
    github_pac: bool,
    download_threads: u32,
    download_path: String,
    download_popup: bool,
    download_done_hide_window: bool,
    worker_mirrors: Vec<crate::settings::WorkerMirror>,
}

async fn api_settings() -> Response {
    write_json(&SettingsResp {
        autostart: settings::autostart_enabled(),
        close_to_tray: settings::close_to_tray(),
        github_pac: settings::github_pac(),
        download_threads: settings::download_threads(),
        download_path: settings::download_path(),
        download_popup: settings::download_popup(),
        download_done_hide_window: settings::download_done_hide_window(),
        worker_mirrors: settings::worker_mirrors(),
    })
}

/// 弹系统目录选择框（阻塞调用放 spawn_blocking，别卡 axum 线程）。
/// 选完立即落盘记住，不必等点“开始下载”。
async fn api_pick_folder() -> Response {
    let picked = tokio::task::spawn_blocking(pick_folder_blocking)
        .await
        .ok()
        .flatten();
    match picked {
        Some(path) => match settings::set_download_path(path.clone()) {
            Ok(()) => write_json(&serde_json::json!({"ok": true, "path": path})),
            Err(e) => err_json(e),
        },
        None => write_json(&serde_json::json!({"ok": false, "canceled": true})),
    }
}

/// Windows 11 现代“选择文件夹”对话框（IFileOpenDialog + 只选文件夹）；取消返回 None。
fn pick_folder_blocking() -> Option<String> {
    use windows::core::w;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };
    unsafe {
        let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let picked = (|| -> windows::core::Result<String> {
            let dlg: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_ALL)?;
            dlg.SetOptions(FOS_PICKFOLDERS | FOS_PATHMUSTEXIST)?;
            dlg.SetTitle(w!("选择下载保存文件夹"))?;
            dlg.Show(Some(HWND::default()))?;
            let item = dlg.GetResult()?;
            let name = item.GetDisplayName(SIGDN_FILESYSPATH)?;
            Ok(String::from_utf16_lossy(name.as_wide()))
        })();
        if init.is_ok() {
            CoUninitialize();
        }
        picked.ok()
    }
}

async fn api_show() -> Response {
    // 界面已死的旧实例让位：回 ok:false 自退，新实例等锁接管。
    if crate::desktop::ui_dead() {
        crate::desktop::quit_via_proxy();
        err_json("界面不可用, 旧实例退出中")
    } else if crate::desktop::show_via_proxy() {
        ok_json()
    } else {
        err_json("无窗口(headless 或事件循环未就绪)")
    }
}

/// 开关类设置的统一应答。
fn on_flag_response(r: Result<(), String>) -> Response {
    match r {
        Ok(_) => ok_json(),
        Err(e) => err_json(e),
    }
}

async fn api_autostart(axum::Json(body): axum::Json<OnBody>) -> Response {
    on_flag_response(settings::set_autostart(body.on))
}

async fn api_close_to_tray(axum::Json(body): axum::Json<OnBody>) -> Response {
    on_flag_response(settings::set_close_to_tray(body.on))
}

async fn api_download_popup(axum::Json(body): axum::Json<OnBody>) -> Response {
    on_flag_response(settings::set_download_popup(body.on))
}

/// 浏览器转交的下载完成后自动收窗（缩回托盘）。
async fn api_download_done_hide(axum::Json(body): axum::Json<OnBody>) -> Response {
    on_flag_response(settings::set_download_done_hide_window(body.on))
}

#[derive(Deserialize)]
struct ThreadsBody {
    /// 0 = 自动。
    threads: u32,
}

/// 下载线程数（下拉选中即存，不必等开始下载）。
async fn api_download_threads(axum::Json(body): axum::Json<ThreadsBody>) -> Response {
    let t = body.threads.min(crate::server::mitm::download::MAX_K as u32);
    on_flag_response(settings::set_download_threads(t))
}

async fn api_github_pac(
    State(st): State<Arc<App>>,
    axum::Json(body): axum::Json<OnBody>,
) -> Response {
    if let Err(e) = settings::set_github_pac(body.on) {
        return err_json(e);
    }
    if crate::server::running() {
        match settings::ensure_system_proxy() {
            Ok(note) => st.logs.log(&format!("系统代理: {note}")),
            Err(e) => st.logs.log(&format!("系统代理应用失败: {e}")),
        }
    } else {
        settings::remove_system_proxy();
    }
    st.logs.log(&format!(
        "分流接管已{}, {}",
        if body.on { "开启" } else { "关闭" },
        if crate::server::running() {
            "系统代理已同步"
        } else {
            "代理未运行, 未接管"
        }
    ));
    ok_json()
}
