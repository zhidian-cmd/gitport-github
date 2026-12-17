//! 自启注册表 / 关窗到托盘 / 分流开关（settings.json 持久化）/ 系统代理 PAC 接管。
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use windows::Win32::Networking::WinInet::{
    PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "gitport-github";
const INTERNET_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// WinINET 连接级代理配置存于此二进制值；AutoConfigURL 只是镜像。
const CONNECTIONS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
const CONN_SETTINGS_VALUE: &str = "DefaultConnectionSettings";

/// 域名压缩能力：查表三种取值 + 未知(Any)。Any 不落盘，表示"没测过，全发 br,gzip 后观察"。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encoding {
    Br,
    Gzip,
    /// 上游不提供压缩（裸奔）。
    None,
    /// 未知：全发 br,gzip，拿到响应后观察记下。
    Any,
}

impl Encoding {
    /// 按标记与客户端解压能力取交集得 accept-encoding；无交集则不写头（上游回明文）。
    pub fn accept_value(self, client_br: bool, client_gzip: bool) -> Option<&'static str> {
        match self {
            Encoding::Br => client_br.then_some("br"),
            Encoding::Gzip => client_gzip.then_some("gzip"),
            Encoding::None => None,
            Encoding::Any => match (client_br, client_gzip) {
                (true, true) => Some("br, gzip"),
                (true, false) => Some("br"),
                (false, true) => Some("gzip"),
                (false, false) => None,
            },
        }
    }
}

/// 总机分诊表一行：去向键（intercept/download/cache/shard）+ 网址模式清单。
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct IntentRow {
    pub intent: String,
    pub patterns: Vec<String>,
}

/// 自定义镜像：url 反代地址、on 是否进链、template 用法模板（空=前缀拼接）。
#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct WorkerMirror {
    pub url: String,
    /// 不写 on 视为启用。
    #[serde(default = "on_by_default")]
    pub on: bool,
    #[serde(default)]
    pub template: String,
    /// 探测失败：标红、不进镜像链，不删条目。
    #[serde(default)]
    pub invalid: bool,
}

fn on_by_default() -> bool {
    true
}

/// 分诊表默认行：与代码内建分诊一致，用于全新安装落盘与坏值兜底。
fn default_intent_rows() -> Vec<IntentRow> {
    let row = |intent: &str, pats: &[&str]| IntentRow {
        intent: intent.to_string(),
        patterns: pats.iter().map(|s| s.to_string()).collect(),
    };
    vec![
        row(
            "intercept",
            &[
                "collector.github.com",
                "alive.github.com",
                "ads.pixiv.net",
                "api.github.com/_private/browser/*",
            ],
        ),
        row(
            "download",
            &[
                "codeload.github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
            ],
        ),
        row(
            "cache",
            &[
                "github.com/",
                "github.com/assets-cdn/worker/*",
                "viewscreen.githubusercontent.com/*.{asset}",
                "github.githubassets.com",
                "camo.githubusercontent.com",
                "avatars.githubusercontent.com",
                "user-images.githubusercontent.com",
                "private-user-images.githubusercontent.com",
                "media.githubusercontent.com",
                "raw.githubusercontent.com",
                "*.{media}",
            ],
        ),
        row(
            "shard",
            &[
                "*.pximg.net/*",
                "www.pixiv.net/*.{media}",
                "www.pixiv.net/*.{asset}",
                "embed.pixiv.net/*.{media}",
                "embed.pixiv.net/*.{asset}",
            ],
        ),
    ]
}

/// 首启内置镜像默认表：失败顺延，用户删后不再出现。
fn default_worker_mirrors() -> Vec<WorkerMirror> {
    [
        ("https://gh-proxy.org", ""),
        ("https://gh-proxy.com", ""),
        ("https://ghgo.de5.net", ""),
        ("https://gh.meali.top", ""),
        ("https://gh.dpik.top", ""),
        ("https://ghproxy.icu", ""),
        ("https://v4.gh-proxy.org", "{mirror}/{url}"),
        ("https://v6.gh-proxy.org", "{mirror}/{url}"),
        ("https://cdn.gh-proxy.org", "{mirror}/{url}"),
        ("https://axisnow.gh-proxy.org", "{mirror}/{url}"),
    ]
    .iter()
    .map(|(u, tpl)| WorkerMirror {
        url: u.to_string(),
        on: true,
        template: tpl.to_string(),
        invalid: false,
    })
    .collect()
}

/// 进程内设置真源，单锁整包；持 state() 守卫期间不得再调任何读设置的函数（同线程锁不可重入）。
static SETTINGS: OnceLock<Mutex<SettingsFile>> = OnceLock::new();
static EXE_DIR: OnceLock<PathBuf> = OnceLock::new();
/// 启动读 settings.json 失败即置位：本会话设置层拒绝写入，宁可不保存也不拿缺省值覆盖用户文件。
static LOAD_FAILED: AtomicBool = AtomicBool::new(false);
/// 分诊表代际：表内容变更时自增，供 intent 缓存判断是否需要重建。
static INTENT_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn state() -> std::sync::MutexGuard<'static, SettingsFile> {
    // load 前的兜底初值：downloadPopup 默认开、镜像表铺内置默认。
    SETTINGS
        .get_or_init(|| {
            Mutex::new(SettingsFile {
                download_popup: true,
                worker_mirrors: default_worker_mirrors(),
                intent_table: default_intent_rows(),
                ..SettingsFile::default()
            })
        })
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

pub fn init_exe_dir(dir: &Path) {
    let _ = EXE_DIR.set(dir.to_path_buf());
}

/// 本进程 exe 文件名，用于判定自启项是否指向自身。
pub fn exe_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_default()
}

/// exe 所在目录（缓存/配置落盘基准）。
pub fn exe_dir() -> PathBuf {
    EXE_DIR.get().cloned().unwrap_or_else(|| PathBuf::from("."))
}

pub fn github_pac() -> bool {
    state().github_pac
}

pub fn set_github_pac(on: bool) -> Result<(), String> {
    save_with_rollback(|| state().github_pac, |v| state().github_pac = v, on)
}

/// 下载器通道数上限（0=按文件大小自动，UI 档位封顶 32）；settings.json 手改生效。
pub fn download_threads() -> u32 {
    state().download_threads
}

pub fn download_path() -> String {
    state().download_path.clone()
}

/// 保存下载目录（UI 选择或手填后调用），入口先经 normalize_dir 清洗。
pub fn set_download_path(p: String) -> Result<(), String> {
    save_with_rollback(
        || state().download_path.clone(),
        |v| state().download_path = v,
        normalize_dir(&p),
    )
}

/// 目录串清洗：Windows 显示与落盘统一一道工序；`D:////a//b\` → `D:\a\b`。
fn normalize_dir(p: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return String::new();
    }
    let unified = p.replace('/', "\\");
    let mut out = String::with_capacity(unified.len());
    for c in unified.chars() {
        // 连续分隔符折叠成一个；开头两个反斜杠放行（UNC \\server）。
        if c == '\\' && out.ends_with('\\') && out.len() > 1 {
            continue;
        }
        out.push(c);
    }
    // 去尾分隔符；`C:\` 这类根除外。
    if out.len() > 3 && out.ends_with('\\') {
        out.pop();
    }
    out
}

/// 浏览器下载转交后是否弹出进度页（关=静默，文件照落保存目录）。
pub fn download_popup() -> bool {
    state().download_popup
}

pub fn set_download_popup(on: bool) -> Result<(), String> {
    save_with_rollback(|| state().download_popup, |v| state().download_popup = v, on)
}

/// 浏览器转交的下载完成后自动收窗（缩回托盘）。
pub fn download_done_hide_window() -> bool {
    state().download_done_hide_window
}

pub fn set_download_done_hide_window(on: bool) -> Result<(), String> {
    save_with_rollback(
        || state().download_done_hide_window,
        |v| state().download_done_hide_window = v,
        on,
    )
}

/// 线程数写入（0=自动）。
pub fn set_download_threads(n: u32) -> Result<(), String> {
    save_with_rollback(
        || state().download_threads,
        |v| state().download_threads = v,
        n,
    )
}

// 只动 WinINET 的 AutoConfigURL；ProxyServer/ProxyEnable 永不触碰。

fn pac_url() -> String {
    format!("http://127.0.0.1:{}/proxy.pac", crate::config::webui_port())
}

fn internet_settings_key() -> Result<RegKey, String> {
    // 只开读权限：改代理须走 InternetSetOption，KEY_SET_VALUE 会拒绝访问。
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(INTERNET_SETTINGS_KEY, KEY_READ)
        .map_err(|e| format!("打开 Internet Settings 失败: {e}"))
}

/// AutoConfigURL 只是镜像值，写不进去不算错误。
fn mirror_auto_config_url(value: Option<&str>) {
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(INTERNET_SETTINGS_KEY, KEY_READ | KEY_SET_VALUE)
    else {
        return;
    };
    match value {
        Some(v) => {
            let _ = key.set_value("AutoConfigURL", &v);
        }
        None => {
            let _ = key.delete_value("AutoConfigURL");
        }
    }
}

fn get_auto_config_url(key: &RegKey) -> String {
    key.get_value::<String, _>("AutoConfigURL")
        .unwrap_or_default()
}

/// 是否本程序的 PAC：`127.0.0.1:端口/proxy.pac`，端口无关。
fn is_our_pac(cur: &str) -> bool {
    let rest = cur
        .trim()
        .strip_prefix("http://")
        .or_else(|| cur.trim().strip_prefix("https://"));
    let Some((hostport, path)) = rest.and_then(|r| r.split_once('/')) else {
        return false;
    };
    let Some((host, port)) = hostport.rsplit_once(':') else {
        return false; // 必须带端口
    };
    host == "127.0.0.1"
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
        && path == "proxy.pac"
}

/// 需备份的 PAC：非空且非本次/上次所写。
fn should_backup_foreign(cur: &str, pac: &str, last_pac: &str) -> bool {
    let cur = cur.trim();
    !cur.is_empty() && cur != pac.trim() && cur != last_pac.trim()
}

/// PAC 是否自家写入：last_pac 精确比较，空则退回形状判定。
fn pac_is_ours(x: &str, last_pac: &str) -> bool {
    let last = last_pac.trim();
    if last.is_empty() {
        return is_our_pac(x);
    }
    x.trim() == last
}

/// 广播代理设置变更（WinINET 已链上 wininet.dll，无需动态解析）。
fn refresh_wininet() {
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

/// 连接级代理配置：须置 PROXY_TYPE_AUTO_PROXY_URL 位，失败返回 Win32 错误码。
fn apply_conn_options(flags: u32, pac: Option<&str>) -> Result<(), u32> {
    use windows::core::PWSTR;
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION,
        INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
        INTERNET_PER_CONN_OPTION_LISTW,
    };

    // 字符串调用期间须有效可写。
    let mut pac_buf: Vec<u16> = pac
        .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect())
        .unwrap_or_default();

    let mut opts: [INTERNET_PER_CONN_OPTIONW; 2] = unsafe { std::mem::zeroed() };
    opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
    opts[0].Value.dwValue = flags;
    let mut n = 1u32;
    if !pac_buf.is_empty() {
        opts[1].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
        opts[1].Value.pszValue = PWSTR(pac_buf.as_mut_ptr());
        n = 2;
    }

    let mut list = INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: PWSTR::null(),
        dwOptionCount: n,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    };
    unsafe {
        match InternetSetOptionW(
            None,
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            Some(&mut list as *mut _ as *const std::ffi::c_void),
            std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        ) {
            Ok(()) => Ok(()),
            Err(e) => Err(e.code().0 as u32),
        }
    }
}

/// 兜底：PAC URL 已存但标志位未置时补位；只改 flags 4 字节，不碰 blob 字符串。
fn force_pac_flag() -> Result<(), String> {
    // 现值已是 直连+PAC 就不写（force_conn_flags 会无条件覆盖）。
    let conn = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(CONNECTIONS_KEY, KEY_READ)
        .map_err(|e| format!("打开 Connections 失败: {e}"))?;
    let raw: winreg::RegValue = conn
        .get_raw_value(CONN_SETTINGS_VALUE)
        .map_err(|e| format!("读 {CONN_SETTINGS_VALUE} 失败: {e}"))?;
    if raw.bytes.len() < 12 {
        return Err(format!("{CONN_SETTINGS_VALUE} 长度异常"));
    }
    let flags = u32::from_le_bytes([raw.bytes[8], raw.bytes[9], raw.bytes[10], raw.bytes[11]]);
    if flags & (PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_DIRECT)
        == (PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_DIRECT)
    {
        return Ok(());
    }
    force_conn_flags(flags | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_DIRECT)
}

/// 按开关接管/还原系统代理（幂等），只备份用户配置。
pub fn ensure_system_proxy() -> Result<String, String> {
    let key = internet_settings_key()?;
    let cur = get_auto_config_url(&key);
    let pac = pac_url();
    if github_pac() {
        // 备份判定以 last_pac 认自己的残留，不用 is_our_pac。
        let last = state().last_pac.clone();
        if should_backup_foreign(&cur, &pac, &last) {
            state().proxy_backup = cur.clone();
        }
        // 不走 cur == pac 早退：重复设置无副作用。
        let note =
            match apply_conn_options(PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL, Some(&pac)) {
                Ok(()) => "已接管".to_string(),
                Err(code) => {
                    force_pac_flag().map_err(|e| {
                        format!("InternetSetOption 失败(Win32 {code})，补 PAC 位也失败: {e}")
                    })?;
                    format!("已接管(InternetSetOption 返回 Win32 {code}，用注册表补的 PAC 位)")
                }
            };
        // 顺带留镜像值供自愈与归属判断。
        mirror_auto_config_url(Some(&pac));
        // 回读确认镜像值写入；未写入时连接级仍生效，需在返回值说明。
        let mirrored = get_auto_config_url(&key).trim() == pac.trim();
        state().last_pac = pac.clone();
        refresh_wininet();
        let git_note = ensure_git_proxy();
        save_logged();
        let note = if mirrored {
            note
        } else {
            format!("{note}(注册表镜像值未写入, 关闭时将按连接级还原)")
        };
        return Ok(format!("{note}; {git_note}"));
    }
    let git_note = remove_git_proxy();
    clear_if_ours(&key, &cur)?;
    Ok(format!("未开启分流, 已还原; {git_note}"))
}

/// 还原系统代理：只还原 last_pac 精确匹配的 PAC，别家不碰。
pub fn remove_system_proxy() -> String {
    let git_note = remove_git_proxy();
    let key = match internet_settings_key() {
        Ok(k) => k,
        // 打不开键须让调用方看见，不得返回正常字符串。
        Err(e) => return format!("{git_note}; 系统代理还原失败: {e}"),
    };
    let cur = get_auto_config_url(&key);
    match clear_if_ours(&key, &cur) {
        Ok(()) => git_note,
        Err(e) => format!("{git_note}; 系统代理还原失败(备份已保留): {e}"),
    }
}

/// 还原兜底：WinINET 失败时改注册表 flags 4 字节（不碰 blob URL）；与接管方向 force_pac_flag 分开。
fn force_conn_flags(want: u32) -> Result<(), String> {
    let conn = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(CONNECTIONS_KEY, KEY_READ | KEY_SET_VALUE)
        .map_err(|e| format!("打开 Connections 失败: {e}"))?;
    let raw: winreg::RegValue = conn
        .get_raw_value(CONN_SETTINGS_VALUE)
        .map_err(|e| format!("读 {CONN_SETTINGS_VALUE} 失败: {e}"))?;
    if raw.bytes.len() < 12 {
        return Err(format!("{CONN_SETTINGS_VALUE} 长度异常"));
    }
    let mut bytes = raw.bytes.to_vec();
    bytes[8..12].copy_from_slice(&want.to_le_bytes());
    conn.set_raw_value(
        CONN_SETTINGS_VALUE,
        &winreg::RegValue {
            bytes: bytes.into(),
            vtype: raw.vtype,
        },
    )
    .map_err(|e| format!("写 {CONN_SETTINGS_VALUE} 失败: {e}"))?;
    Ok(())
}

/// 还原只动 last_pac 精确匹配的 PAC；失败保留备份并报错，WinINET 失败时补注册表兜底。
fn restore_or_clear(key: &RegKey) -> Result<(), String> {
    let (backup, last) = {
        let st = state();
        (st.proxy_backup.clone(), st.last_pac.clone())
    };
    let keep_manual = manual_proxy_active(key);
    // 只排除 last_pac，其余备份一律还原。
    if !backup.is_empty() && !pac_is_ours(&backup, &last) {
        // 原用自动配置脚本时连标志位一起还原。
        let want = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL;
        if let Err(code) = apply_conn_options(want, Some(&backup)) {
            force_conn_flags(want)
                .map_err(|e| format!("还原 PAC 失败(Win32 {code})，注册表补 flags 也失败: {e}"))?;
        }
        mirror_auto_config_url(Some(&backup));
        // 回读校验：未真还原则保留备份报错，避免丢原配置。
        let now = get_auto_config_url(key);
        if !now.eq_ignore_ascii_case(backup.trim()) {
            return Err(format!(
                "还原 PAC 未生效(期望 {backup}, 实际 {now:?}), 已保留原配置备份"
            ));
        }
    } else {
        // 无备份则关闭自动配置脚本（含标志位）。
        let flags = if keep_manual {
            PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY
        } else {
            PROXY_TYPE_DIRECT
        };
        if let Err(code) = apply_conn_options(flags, None) {
            force_conn_flags(flags)
                .map_err(|e| format!("关闭自动配置失败(Win32 {code})，注册表补 flags 也失败: {e}"))?;
        }
        // 删值后须回读确认，否则残留会被当成用户配置备份。
        mirror_auto_config_url(None);
        let left = get_auto_config_url(key);
        if !left.trim().is_empty() {
            return Err(format!(
                "关闭 PAC 未生效(注册表仍有 {left:?}), 已保留标记以便重试"
            ));
        }
    }
    {
        let mut st = state();
        st.proxy_backup = String::new();
        st.last_pac = String::new();
    }
    refresh_wininet();
    save_logged();
    Ok(())
}

/// 是否生效的手动代理（ProxyEnable=1 且 ProxyServer 非空）。
fn manual_proxy_active(key: &RegKey) -> bool {
    let enabled = key.get_value::<u32, _>("ProxyEnable").unwrap_or(0) != 0;
    let server = key
        .get_value::<String, _>("ProxyServer")
        .unwrap_or_default();
    enabled && !server.trim().is_empty()
}

/// 仅还原上次写入的 PAC，别家不碰。
fn clear_if_ours(key: &RegKey, cur: &str) -> Result<(), String> {
    let last = state().last_pac.clone();
    // last_pac 非空即曾接管，镜像被拦也要还原，否则留死 PAC。
    if !pac_is_ours(cur, &last) && !is_our_pac(&last) {
        return Ok(());
    }
    restore_or_clear(key)
}

pub fn close_to_tray() -> bool {
    state().close_to_tray
}

pub fn mitm() -> bool {
    state().mitm
}

pub fn window_rect() -> Option<(i32, i32, i32, i32)> {
    let v = state().win_rect;
    if v[2] < 400 || v[3] < 300 {
        return None;
    }
    Some((v[0], v[1], v[2], v[3]))
}

pub fn set_window_rect(l: i32, t: i32, w: i32, h: i32) -> Result<(), String> {
    state().win_rect = [l, t, w, h];
    save()
}

/// 开关统一写法：存内存+落盘；落盘失败回滚内存（SAVE_LOCK 全程持锁，prev 即真前值）。
fn save_with_rollback<T>(get: impl Fn() -> T, set: impl Fn(T), val: T) -> Result<(), String> {
    let _guard = SAVE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let prev = get();
    set(val);
    if let Err(e) = save_locked() {
        set(prev);
        return Err(e);
    }
    Ok(())
}

pub fn set_close_to_tray(on: bool) -> Result<(), String> {
    save_with_rollback(|| state().close_to_tray, |v| state().close_to_tray = v, on)
}

pub fn set_mitm(on: bool) -> Result<(), String> {
    save_with_rollback(|| state().mitm, |v| state().mitm = v, on)
}

/// 串发游标表：键位顺序为路由表全量，读兼容数组/对象、写只写对象。
#[derive(Clone, Debug, PartialEq, Eq)]
struct LastIpTable(Vec<(String, String)>);

impl LastIpTable {
    /// 按规范键序成表；路由表未装载时原样保留，表外旧键（_vice/~2）丢弃。
    fn from_marks(marks: impl IntoIterator<Item = (String, String)>) -> Self {
        let keys = crate::robot::route::cursor_keys();
        if keys.is_empty() {
            return LastIpTable(marks.into_iter().collect());
        }
        let mut pending: HashMap<String, String> = marks.into_iter().collect();
        let rows = keys
            .into_iter()
            .map(|key| {
                let ip = pending.remove(&key).unwrap_or_default();
                (key, ip)
            })
            .collect();
        LastIpTable(rows)
    }

    fn marks(&self) -> &[(String, String)] {
        &self.0
    }
}

// 全新安装也铺满键位，落盘为空串而非空对象。
impl Default for LastIpTable {
    fn default() -> Self {
        Self::from_marks(std::iter::empty::<(String, String)>())
    }
}

impl Serialize for LastIpTable {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        // 按现有顺序写，不经 Map 中转（未开 preserve_order 会重排）。
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (key, ip) in &self.0 {
            map.serialize_entry(key, ip)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for LastIpTable {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::from_marks(HashMap::<String, String>::deserialize(d)?))
    }
}

/// 单字段容错：坏值只回退该字段。
fn lenient<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    let raw = serde_json::Value::deserialize(d)?;
    Ok(T::deserialize(raw).unwrap_or_default())
}

/// 镜像地址清洗+校验（与界面同校验一处）：trim、去尾斜杠；须 https:// 开头且无空格。
fn sanitize_mirror_url(raw: &str) -> Option<String> {
    let u = raw.trim().trim_end_matches('/');
    (u.starts_with("https://") && !u.contains(' ')).then(|| u.to_string())
}

/// 镜像注册表容错：数组元素字符串/对象都认，整段写坏只丢该段。
fn lenient_mirrors<'de, D>(d: D) -> Result<Vec<WorkerMirror>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum One {
        Url(String),
        Full(WorkerMirror),
    }
    let list: Vec<One> = Vec::<One>::deserialize(d).unwrap_or_default();
    Ok(list
        .into_iter()
        .filter_map(|one| {
            let m = match one {
                One::Url(url) => WorkerMirror {
                    url,
                    on: true,
                    template: String::new(),
                    invalid: false,
                },
                One::Full(m) => m,
            };
            let url = sanitize_mirror_url(&m.url)?;
            Some(WorkerMirror {
                url,
                on: m.on,
                template: m.template,
                invalid: m.invalid,
            })
        })
        .collect())
}

#[derive(Serialize, Deserialize, Default, Clone)]
// 字段名(camelCase)即落盘格式不可改；容器 default 管漏键，字段 lenient 管坏值。
#[serde(rename_all = "camelCase", default)]
struct SettingsFile {
    #[serde(deserialize_with = "lenient")]
    close_to_tray: bool,
    #[serde(deserialize_with = "lenient")]
    mitm: bool,
    #[serde(deserialize_with = "lenient")]
    win_rect: [i32; 4],
    #[serde(rename = "githubPAC", deserialize_with = "lenient")]
    github_pac: bool,
    #[serde(deserialize_with = "lenient")]
    download_threads: u32,
    /// 上次使用的下载保存目录。
    #[serde(deserialize_with = "lenient")]
    download_path: String,
    /// 浏览器下载转交后是否弹出进度页。
    #[serde(deserialize_with = "lenient")]
    download_popup: bool,
    /// 浏览器转交的下载完成后自动收窗（缩回托盘，代理不停）；UI 手输不受影响。
    #[serde(deserialize_with = "lenient")]
    download_done_hide_window: bool,
    #[serde(deserialize_with = "lenient")]
    proxy_backup: String,
    /// git 代理原值备份（http\u{1}https 两段），恢复后清空。
    #[serde(deserialize_with = "lenient")]
    git_proxy_backup: String,
    #[serde(deserialize_with = "lenient")]
    last_pac: String, // 最后写入的 PAC URL，用于识别自身残留
    #[serde(deserialize_with = "lenient")]
    last_ip: LastIpTable, // 串发游标，恒全量键位、规范序
    /// 镜像注册表：settings.json 永久记录。
    #[serde(deserialize_with = "lenient_mirrors")]
    worker_mirrors: Vec<WorkerMirror>,
    /// 总机分诊表：四键（intercept/download/cache/shard）各自的网址模式清单。漏键/坏值回默认表。
    #[serde(default = "default_intent_rows", deserialize_with = "lenient_intents")]
    intent_table: Vec<IntentRow>,
    /// 域名压缩能力实测记忆："br"/"gzip"/"none"；查不到即"不知道"=全发后观察记下。
    #[serde(deserialize_with = "lenient")]
    encoding_table: HashMap<String, String>,
}

/// 分诊表容错：数组坏损/缺键回默认表；单行 intent 名非法或模式空则丢该行，全坏回默认表。
fn lenient_intents<'de, D>(d: D) -> Result<Vec<IntentRow>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = serde_json::Value::deserialize(d).unwrap_or(serde_json::Value::Null);
    let rows: Vec<IntentRow> = serde_json::from_value(raw).unwrap_or_default();
    let valid: Vec<IntentRow> = rows
        .into_iter()
        .filter(|r| {
            matches!(
                r.intent.as_str(),
                "intercept" | "download" | "cache" | "shard"
            ) && !r.patterns.is_empty()
        })
        .collect();
    Ok(if valid.is_empty() {
        default_intent_rows()
    } else {
        valid
    })
}

fn settings_path() -> PathBuf {
    exe_dir().join("settings.json")
}

/// 坏 JSON 捞回单个字符串字段：按 key:value 定位后交给 serde_json 流式解析，截断/非字符串一律 None，绝不编造。
fn salvage_str_field(raw: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let rest = &raw[raw.find(&pat)? + pat.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    serde_json::Deserializer::from_str(val)
        .into_iter::<String>()
        .next()?
        .ok()
}

/// 读 settings.json：新旧实例退出交接窗口可能短暂共享冲突，重试 5×200ms；NotFound 立即返回（全新安装路径）。
fn read_settings_with_retry() -> std::io::Result<String> {
    let mut last: Option<std::io::Error> = None;
    for _ in 0..5 {
        match std::fs::read_to_string(settings_path()) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("读取失败")))
}

pub fn load() {
    match read_settings_with_retry() {
        Ok(raw) => {
            // serde_json 不认 UTF-8 BOM。
            let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            match serde_json::from_str::<SettingsFile>(raw) {
                Ok(v) => apply(v),
                Err(e) => {
                    // 回默认前留底坏文件：gitProxyBackup 仅此一份副本。
                    let bak = settings_path().with_extension("json.bak");
                    let bak_ok = std::fs::write(&bak, raw.as_bytes()).is_ok();
                    // 从坏 JSON 捞回 gitProxyBackup 以便走还原。
                    let v = SettingsFile {
                        git_proxy_backup: salvage_str_field(raw, "gitProxyBackup")
                            .unwrap_or_default(),
                        ..SettingsFile::default()
                    };
                    crate::logger::crash(&format!(
                        "[设置] settings.json 解析失败({e}), 已整份回默认{}; 原文件留底 {}{}",
                        if v.git_proxy_backup.is_empty() {
                            ""
                        } else {
                            "(已捞回 git 代理备份)"
                        },
                        bak.display(),
                        if bak_ok { "" } else { "(留底写失败!)" }
                    ));
                    apply(v);
                }
            }
        }
        // 全新安装首启落全键位空模板。
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            save_logged();
        }
        // 读失败绝不静默：置拒绝写标志，本会话设置层只读不写（否则缺省值会在后续保存时整包顶掉用户文件）。
        Err(e) => {
            LOAD_FAILED.store(true, Ordering::Relaxed);
            crate::logger::crash(&format!(
                "[设置] settings.json 读取失败({e}), 本会话设置层拒绝写入, 保护磁盘文件不被缺省值覆盖"
            ));
        }
    }
    heal_stale_proxy();
    // git 残留自愈：启动时清掉故障退出的代理/CA 键。
    if !github_pac() {
        remove_git_proxy();
    }
}

/// 测试诊断用小解析器。
#[cfg(test)]
fn parse(raw: &str) -> SettingsFile {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    serde_json::from_str(raw).unwrap_or_default()
}

fn apply(v: SettingsFile) {
    *state() = v;
    // 表已换，通知 intent 缓存丢弃旧展开。
    INTENT_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// 保存互斥：快照与写盘全程持锁，防旧快照覆写。
static SAVE_LOCK: Mutex<()> = Mutex::new(());

/// 带留痕落盘：写盘失败记 crash.log。
fn save_logged() {
    if let Err(e) = save() {
        crate::logger::crash(&format!("[设置] settings.json 落盘失败: {e}"));
    }
}

fn save() -> Result<(), String> {
    let _guard = SAVE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    save_locked()
}

/// 调用方已持 SAVE_LOCK 时用此函数，锁不可重入。
fn save_locked() -> Result<(), String> {
    if LOAD_FAILED.load(Ordering::Relaxed) {
        return Err("settings.json 读取失败, 本会话拒绝覆盖写".into());
    }
    let json = serde_json::to_string_pretty(&*state()).map_err(|e| e.to_string())?;
    let p = settings_path();
    crate::fsx::write_atomic(&p, json.as_bytes()).map_err(|e| e.to_string())?;
    // 每次重收紧：rename 后新文件继承目录 ACL，非旧 DACL。
    let _ = crate::winsec::restrict_to_current_user(&p.to_string_lossy());
    Ok(())
}

fn heal_stale_proxy() {
    // 自愈门：开关开着或有备份才碰注册表——关 + 无备份 = 从没摸过系统 PAC。
    let touched = github_pac() || !state().proxy_backup.trim().is_empty();
    if !touched {
        return;
    }
    let Ok(key) = internet_settings_key() else {
        return;
    };
    let cur = get_auto_config_url(&key);
    let last = state().last_pac.clone();
    if cur.is_empty() || !pac_is_ours(&cur, &last) {
        // 干净或别家的 PAC 不碰，留给 ensure_system_proxy。
        return;
    }
    let _ = restore_or_clear(&key); // 自愈失败保留备份，下次还能重试
}

/* ---------- git 全局代理：与 PAC 同款生命周期 ---------- */

/// 写进 git 的代理地址：本地 HTTP CONNECT 入口。
fn git_proxy_url() -> String {
    format!("http://127.0.0.1:{}", crate::config::proxy_port())
}

/// CA 信任键：按 URL 作用域只对 GitHub 系生效，不动全局 sslBackend；键名须全小写（.sslcainfo）。
const GIT_CA_KEYS: &[&str] = &[
    "http.https://github.com/.sslcainfo",
    "http.https://codeload.github.com/.sslcainfo",
    "http.https://raw.githubusercontent.com/.sslcainfo",
    "http.https://objects.githubusercontent.com/.sslcainfo",
    "http.https://release-assets.githubusercontent.com/.sslcainfo",
    "http.https://media.githubusercontent.com/.sslcainfo",
];
const GIT_PROXY_KEYS: &[&str] = &["http.proxy", "https.proxy"];
/// 备份两段的分隔符。
const GIT_BACKUP_SEP: char = '\u{1}';

// git 全局配置直接编辑 ~/.gitconfig，避免 git.exe 子进程崩溃(0xc0000142)；只动白名单键，解析失败只读不动。

/// git 全局配置路径：GIT_CONFIG_GLOBAL > HOME > USERPROFILE。
fn git_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GIT_CONFIG_GLOBAL") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok())
        .filter(|h| !h.is_empty())?;
    Some(PathBuf::from(home).join(".gitconfig"))
}

/// .gitconfig 的一行，raw 恒为原文，未编辑行字节级回写。
enum GitLine {
    /// 段头：section 小写，subsection 原样（git 大小写敏感）。
    Section { section: String, sub: Option<String> },
    /// 键值对：key 小写，value 已反转义，indent 沿用原行。
    Pair { indent: String, key: String, value: String },
    /// 注释/空行等。
    Verbatim,
}

struct GitEntry {
    line: GitLine,
    raw: String,
}

/// 转义解码核心：sub=true 只认 \\ \"（同 git 段头子节）；terminator=Some 时遇未转义 c 即收束，None 解到流尾（裸值）。
fn unescape_into(
    it: &mut std::str::Chars<'_>,
    sub: bool,
    terminator: Option<char>,
    ctx: &str,
) -> Result<(String, bool), String> {
    let mut out = String::new();
    loop {
        match it.next() {
            None => return Ok((out, false)),
            Some(c) if Some(c) == terminator => return Ok((out, true)),
            Some('\\') => match it.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') if !sub => out.push('\n'),
                Some('t') if !sub => out.push('\t'),
                Some('b') if !sub => out.push('\u{8}'),
                Some(other) => return Err(format!("非法转义 \\{other}{ctx}")),
                None => return Err(format!("转义符后无字符{ctx}")),
            },
            Some(c) => out.push(c),
        }
    }
}

/// 值反转义：\\ \" \n \t \b 之外一律拒绝（同 git）。
fn git_unescape(s: &str) -> Result<String, String> {
    Ok(unescape_into(&mut s.chars(), false, None, "")?.0)
}

/// 引号段读取：读到未转义的 `"` 为止，内嵌转义就地解码（sub=true 为段头子节，只认 \\ \"）。
fn read_quoted<'a>(s: &'a str, sub: bool, what: &str, body: &str) -> Result<(String, &'a str), String> {
    let mut it = s.chars();
    let (out, closed) = unescape_into(&mut it, sub, Some('"'), &format!("[{what}] {body:?}"))?;
    if !closed {
        return Err(format!("{what}未闭合 {body:?}"));
    }
    Ok((out, it.as_str()))
}

/// 值转义：对 \ " 换行 制表 退格转义，其余原样。
fn git_escape_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 8);
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            _ => out.push(c),
        }
    }
    out
}

/// 解析一行：段头、key=value（裸值/引号值）、行内 #/; 注释（前为空白才算）；解析失败 → Err。
fn git_parse_line(body: &str) -> Result<GitLine, String> {
    let t = body.trim();
    if t.starts_with('[') {
        // 段头：section 到空白或 ]，可选 subsection，须以 ] 收尾。
        let rest = &t[1..];
        let name_end = rest
            .find(|c: char| c.is_whitespace() || c == ']')
            .ok_or_else(|| format!("段头无结束 {body:?}"))?;
        let section = rest[..name_end].to_ascii_lowercase();
        let after = rest[name_end..].trim_start();
        if let Some(sub_rest) = after.strip_prefix('"') {
            let (sub, tail) = read_quoted(sub_rest, true, "段头子节", body)?;
            let tail = tail.trim_start();
            let tail = tail
                .strip_prefix(']')
                .ok_or_else(|| format!("段头无结束 {body:?}"))?;
            let tail = tail.trim();
            if !tail.is_empty() && !tail.starts_with('#') && !tail.starts_with(';') {
                return Err(format!("段头 ] 后有多余内容 {body:?}"));
            }
            return Ok(GitLine::Section { section, sub: Some(sub) });
        }
        if after.starts_with(']') {
            return Ok(GitLine::Section { section, sub: None });
        }
        return Err(format!("段头格式 {body:?}"));
    }
    // 键行：indent 保留；key 到空白/=/#/; 为止。
    let indent: String = body.chars().take_while(|c| c.is_whitespace()).collect();
    let t = body.trim_start();
    let key_end = t
        .find(|c: char| c.is_whitespace() || c == '=' || c == '#' || c == ';')
        .unwrap_or(t.len());
    let key = t[..key_end].to_ascii_lowercase();
    if key.is_empty() {
        return Err(format!("键行无名 {body:?}"));
    }
    let rest = t[key_end..].trim_start();
    let value = match rest.strip_prefix('=') {
        Some(v) => {
            let v = v.trim_start();
            if let Some(q) = v.strip_prefix('"') {
                // 引号值：处理内部转义，引号后只许注释/空白。
                let (out, tail) = read_quoted(q, false, "值", body)?;
                let tail = tail.trim();
                if !tail.is_empty() && !tail.starts_with('#') && !tail.starts_with(';') {
                    return Err(format!("引号后有多余内容 {body:?}"));
                }
                out
            } else {
                // 裸值：#/; 前是空白才算注释，去尾空白后反转义。
                let chars: Vec<char> = v.chars().collect();
                let mut i = 0;
                let mut prev_space = true;
                let mut end = chars.len();
                while i < chars.len() {
                    let c = chars[i];
                    if c == '\\' {
                        i += 2;
                        prev_space = false;
                        continue;
                    }
                    if (c == '#' || c == ';') && prev_space {
                        end = i;
                        break;
                    }
                    prev_space = c.is_whitespace();
                    i += 1;
                }
                let text: String = chars[..end.min(chars.len())].iter().collect();
                git_unescape(text.trim_end())?
            }
        }
        None => String::new(), // 无等号布尔键读空值（proxy/sslCAInfo 不会如此）
    };
    Ok(GitLine::Pair { indent, key, value })
}

/// 解析 .gitconfig 全文。
fn git_parse(content: &str) -> Result<Vec<GitEntry>, String> {
    let mut out = Vec::new();
    for raw in content.split_inclusive('\n') {
        let body = raw.strip_suffix('\n').unwrap_or(raw);
        let body = body.strip_suffix('\r').unwrap_or(body);
        let line = if body.trim().is_empty() {
            GitLine::Verbatim
        } else {
            git_parse_line(body)?
        };
        out.push(GitEntry { line, raw: raw.to_string() });
    }
    Ok(out)
}

/// 键名拆段：末点后为键名，首点前为段，中间为子节。
fn git_split_key(key: &str) -> Option<(String, Option<String>, String)> {
    let (head, last) = key.rsplit_once('.')?;
    if head.is_empty() || last.is_empty() {
        return None;
    }
    Some(match head.split_once('.') {
        Some((sec, sub)) if !sec.is_empty() && !sub.is_empty() => {
            (sec.to_ascii_lowercase(), Some(sub.to_string()), last.to_ascii_lowercase())
        }
        Some(_) => return None,
        None => (head.to_ascii_lowercase(), None, last.to_ascii_lowercase()),
    })
}

enum GitEdit {
    Set(String),
    Unset,
}

/// 应用键编辑到行表：Set 替换最后出现（无则追加），Unset 删最后出现；同 git replace-last/unset-last。
fn git_apply(
    entries: &mut Vec<GitEntry>,
    target: (String, Option<String>, String),
    edit: GitEdit,
) -> bool {
    let (tsec, tsub, tkey) = target;
    let tsub = tsub.as_deref();
    let mut cur: Option<(String, Option<String>)> = None;
    let mut last_pair: Option<usize> = None;
    let mut last_section: Option<usize> = None;
    for (i, e) in entries.iter().enumerate() {
        match &e.line {
            GitLine::Section { section, sub } => {
                if *section == tsec && sub.as_deref() == tsub {
                    last_section = Some(i);
                }
                cur = Some((section.clone(), sub.clone()));
            }
            GitLine::Pair { key, .. } => {
                if *key == tkey
                    && cur
                        .as_ref()
                        .map(|(s, b)| s == &tsec && b.as_deref() == tsub)
                        .unwrap_or(false)
                {
                    last_pair = Some(i);
                }
            }
            GitLine::Verbatim => {}
        }
    }
    match edit {
        GitEdit::Set(v) => {
            if let Some(i) = last_pair {
                if let GitLine::Pair { indent, key, value } = &mut entries[i].line {
                    if *value == v {
                        return false;
                    }
                    *value = v.clone();
                    entries[i].raw = format!("{indent}{key} = {}\n", git_escape_value(&v));
                    return true;
                }
            }
            let pair_raw = format!("\t{tkey} = {}\n", git_escape_value(&v));
            let pair = GitEntry {
                line: GitLine::Pair { indent: "\t".into(), key: tkey.clone(), value: v },
                raw: pair_raw,
            };
            match last_section {
                Some(si) => {
                    // 插在该段最后（下一个段头之前）。
                    let next_sec = entries
                        .iter()
                        .skip(si + 1)
                        .position(|e| matches!(e.line, GitLine::Section { .. }))
                        .map(|p| si + 1 + p)
                        .unwrap_or(entries.len());
                    entries.insert(next_sec, pair);
                }
                None => {
                    let header = match tsub {
                        Some(s) => format!("[{tsec} \"{}\"]\n", git_escape_value(s)),
                        None => format!("[{tsec}]\n"),
                    };
                    let sec = GitEntry {
                        line: GitLine::Section { section: tsec, sub: tsub.map(String::from) },
                        raw: header,
                    };
                    entries.push(sec);
                    entries.push(pair);
                }
            }
            true
        }
        GitEdit::Unset => match last_pair {
            Some(i) => {
                entries.remove(i);
                true
            }
            None => false,
        },
    }
}

/// 读单个 git 键；未设置时 None。
fn git_get(map: &HashMap<String, String>, key: &str) -> Option<String> {
    map.get(key).cloned().filter(|v| !v.is_empty())
}

/// 键值对组装：多值键取最后（同 git config --list/--get）。
fn git_pairs(entries: &[GitEntry]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, Option<String>)> = None;
    for e in entries {
        match &e.line {
            GitLine::Section { section, sub } => cur = Some((section.clone(), sub.clone())),
            GitLine::Pair { key, value, .. } => {
                let name = match &cur {
                    Some((s, Some(sub))) => format!("{s}.{sub}.{key}"),
                    Some((s, None)) => format!("{s}.{key}"),
                    None => key.clone(),
                };
                out.push((name, value.clone()));
            }
            GitLine::Verbatim => {}
        }
    }
    out
}

/// 读全局键值 map，文件不存在=空。
fn git_map() -> Result<HashMap<String, String>, String> {
    let entries = git_load_entries()?;
    let mut m = HashMap::new();
    for (k, v) in git_pairs(&entries) {
        m.insert(k, v);
    }
    Ok(m)
}

/// git 配置条目：文件不存在=空，非 UTF-8/语法不认识=Err。
fn git_load_entries() -> Result<Vec<GitEntry>, String> {
    let Some(path) = git_config_path() else {
        return Err("找不到 git 全局配置位置".into());
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            let s = String::from_utf8(bytes).map_err(|_| ".gitconfig 不是 UTF-8".to_string())?;
            git_parse(&s)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("读 .gitconfig 失败({e})")),
    }
}

/// 按字节清理（git_map 失败时兜底）：只删值是我们写的整行，其余字节原样，解析不了的行原样保留。
fn git_byte_scrub(path: &Path) -> Result<bool, String> {
    let raw = std::fs::read(path).map_err(|e| format!("读 .gitconfig 失败({e})"))?;
    let ours = git_proxy_url();
    let ca_str = exe_dir().join("ca.crt").to_string_lossy().to_string();
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut touched = false;
    // 当前段：None=段外；键名拼法同 git_split_key（section 小写，subsection 原样）。
    let mut section: Option<(String, Option<String>)> = None;

    for line in raw.split_inclusive(|&b| b == b'\n') {
        // lossy 仅用于识别，不用于重写字节；非 UTF-8/坏格式行一律原样保留。
        let body = String::from_utf8_lossy(line);
        let body = body.trim_end_matches(['\n', '\r']);
        match git_parse_line(body) {
            Ok(GitLine::Section { section: s, sub }) => {
                section = Some((s, sub));
                out.extend_from_slice(line);
            }
            Ok(GitLine::Pair { key, value, .. }) => {
                let full = match &section {
                    Some((s, Some(sub))) => format!("{s}.{sub}.{key}"),
                    Some((s, None)) => format!("{s}.{key}"),
                    None => String::new(),
                };
                let ours_line = (GIT_PROXY_KEYS.contains(&full.as_str()) && value == ours)
                    || (GIT_CA_KEYS.contains(&full.as_str()) && value == ca_str);
                if ours_line {
                    touched = true;
                } else {
                    out.extend_from_slice(line);
                }
            }
            _ => out.extend_from_slice(line),
        }
    }
    if touched {
        crate::fsx::write_atomic(path, &out).map_err(|e| format!("写 .gitconfig 失败({e})"))?;
    }
    Ok(touched)
}

/// 行表回写：原样拼回 + 原子落盘。
fn git_save_entries(path: &Path, entries: &[GitEntry]) -> Result<(), String> {
    let out: String = entries.iter().map(|e| e.raw.as_str()).collect();
    crate::fsx::write_atomic(path, out.as_bytes())
        .map_err(|e| format!("写 .gitconfig 失败({e})"))
}

/// 写一个全局键（替换最后一次出现），改动才落盘。
fn git_set_key(key: &str, value: &str) -> Result<(), String> {
    let Some(path) = git_config_path() else {
        return Err("找不到 git 全局配置位置".into());
    };
    let target =
        git_split_key(key).ok_or_else(|| format!("键名无法拆段({key})"))?;
    let mut entries = git_load_entries()?;
    if git_apply(&mut entries, target, GitEdit::Set(value.to_string())) {
        git_save_entries(&path, &entries)?;
    }
    Ok(())
}

/// 删全局键最后出现；改动才落盘，键不存在不建文件。
fn git_unset_key(key: &str) -> Result<(), String> {
    let Some(path) = git_config_path() else {
        return Err("找不到 git 全局配置位置".into());
    };
    let target =
        git_split_key(key).ok_or_else(|| format!("键名无法拆段({key})"))?;
    let mut entries = git_load_entries()?;
    if git_apply(&mut entries, target, GitEdit::Unset) {
        git_save_entries(&path, &entries)?;
    }
    Ok(())
}

/// 判定键该还原/清掉/不动；当前值是别家的则不动。
fn git_key_action(current: Option<&str>, ours: &str, backup: &str) -> GitKeyAction {
    match current {
        Some(v) if v == ours => {
            if backup.is_empty() {
                GitKeyAction::Unset
            } else {
                GitKeyAction::Restore(backup.to_string())
            }
        }
        _ => GitKeyAction::Keep,
    }
}

enum GitKeyAction {
    Restore(String),
    Unset,
    Keep,
}

/// 开关开：备份原值→写入代理与 CA 信任；git 不可用只留说明。
fn ensure_git_proxy() -> String {
    let Ok(map) = git_map() else {
        return "git 不可用, 跳过代理注入".to_string();
    };
    let ours = git_proxy_url();
    let mut backups: Vec<String> = Vec::new();
    for key in GIT_PROXY_KEYS {
        let cur = git_get(&map, key).unwrap_or_default();
        backups.push(if cur == ours { String::new() } else { cur });
    }
    if backups.iter().any(|b| !b.is_empty()) {
        state().git_proxy_backup = backups.join(&GIT_BACKUP_SEP.to_string());
    }
    for key in GIT_PROXY_KEYS {
        let _ = git_set_key(key, &ours);
    }
    let ca = exe_dir().join("ca.crt");
    if ca.exists() {
        let ca_str = ca.to_string_lossy().to_string();
        for key in GIT_CA_KEYS {
            // 用户自己的 CA 信任不动。
            let cur = git_get(&map, key).unwrap_or_default();
            if cur.is_empty() || cur == ca_str {
                let _ = git_set_key(key, &ca_str);
            }
        }
    }
    let had_backup = backups.iter().any(|b| !b.is_empty());
    if had_backup {
        "git 代理已接管(原配置已备份)".to_string()
    } else {
        "git 代理已接管".to_string()
    }
}

/// 开关关/退出/自愈：只清我们写的值，有备份则还原。
fn remove_git_proxy() -> String {
    let map = match git_map() {
        Ok(m) => m,
        Err(_) => {
            // 整份非 UTF-8（如 GBK）时按字节清残留。
            return match git_config_path() {
                Some(path) => match git_byte_scrub(&path) {
                    Ok(true) => "git 配置非标准编码, 已按字节清掉代理残留".to_string(),
                    Ok(false) => "git 配置非标准编码, 未发现我们的残留".to_string(),
                    Err(e) => format!("git 配置非标准编码, 字节清理失败: {e}"),
                },
                None => "git 不可用, 跳过清理".to_string(),
            };
        }
    };
    let ours = git_proxy_url();
    let backups: Vec<String> = state()
        .git_proxy_backup
        .split(GIT_BACKUP_SEP)
        .map(|s| s.to_string())
        .collect();
    let mut touched = false;
    for (i, key) in GIT_PROXY_KEYS.iter().enumerate() {
        let backup = backups.get(i).map(|s| s.as_str()).unwrap_or("");
        match git_key_action(git_get(&map, key).as_deref(), &ours, backup) {
            GitKeyAction::Restore(v) => {
                let _ = git_set_key(key, &v);
                touched = true;
            }
            GitKeyAction::Unset => {
                let _ = git_unset_key(key);
                touched = true;
            }
            GitKeyAction::Keep => {}
        }
    }
    let ca_str = exe_dir().join("ca.crt").to_string_lossy().to_string();
    for key in GIT_CA_KEYS {
        if git_get(&map, key).as_deref() == Some(ca_str.as_str()) {
            let _ = git_unset_key(key);
            touched = true;
        }
    }
    state().git_proxy_backup = String::new();
    save_logged();
    if touched {
        "git 代理已还原".to_string()
    } else {
        "git 代理无残留".to_string()
    }
}

pub fn last_ips() -> Vec<(String, String)> {
    state().last_ip.marks().to_vec()
}

/// 记录驻留 IP 并同步落盘。
pub fn set_last_ips(marks: Vec<(String, String)>) {
    let next = LastIpTable::from_marks(marks);
    {
        let mut st = state();
        if st.last_ip == next {
            return;
        }
        st.last_ip = next;
    }
    save_logged();
}

pub fn autostart_enabled() -> bool {
    autostart_state()
        .ok()
        .filter(|v| !v.is_empty())
        .is_some_and(|v| autostart_exe_exists(&v))
}

fn parse_exe_path(cmdline: &str) -> Option<&str> {
    if let Some(rest) = cmdline.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            Some(&rest[..end])
        } else {
            Some(rest)
        }
    } else {
        cmdline.split([' ', '\t']).next().filter(|p| !p.is_empty())
    }
}

fn autostart_exe_exists(cmdline: &str) -> bool {
    match parse_exe_path(cmdline) {
        Some(p) if !p.is_empty() => Path::new(p).exists(),
        _ => false,
    }
}

/// 读回自启登记的命令行（启动日志用），空串=未登记。
pub fn autostart_state() -> Result<String, String> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY, KEY_READ)
        .map_err(|e| format!("打开 Run 键失败: {e}"))?;
    Ok(key.get_value::<String, _>(RUN_VALUE).unwrap_or_default())
}

pub fn set_autostart(on: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(RUN_KEY)
        .map_err(|e| format!("打开 Run 键失败: {e}"))?;
    if on {
        key.set_value(RUN_VALUE, &format!("\"{}\" -tray", exe.to_string_lossy()))
            .map_err(|e| format!("写入 Run 键失败: {e}"))?;
    } else {
        let _ = key.delete_value(RUN_VALUE);
    }
    Ok(())
}

pub fn worker_mirrors() -> Vec<WorkerMirror> {
    state().worker_mirrors.clone()
}

/// 测试专用整表覆盖（隔离用）：生产走 set_worker_mirrors（校验+差集+探测）。
#[cfg(test)]
pub fn save_worker_mirrors(list: Vec<WorkerMirror>) {
    state().worker_mirrors = list;
    save_logged();
}

/// 整表保存：校验并落盘，返回新增地址（调用方触发用法探测）。
pub fn set_worker_mirrors(list: Vec<WorkerMirror>) -> Result<Vec<String>, String> {
    // 读旧表/写新表须同一把锁；写完先放锁再 save()，避免自锁。
    let mut norm: Vec<WorkerMirror> = Vec::new();
    let (result, old_snapshot) = {
        let mut guard = state();
        let old_snapshot = guard.worker_mirrors.clone();
        for w in list {
            let u = w.url.trim().trim_end_matches('/');
            if u.is_empty() {
                continue;
            }
            let Some(u) = sanitize_mirror_url(u) else {
                return Err(format!("镜像地址须以 https:// 开头且不含空格: {u}"));
            };
            if norm.iter().any(|x| x.url == u) {
                continue;
            }
            // 同 URL 旧条目的模板与探测结论须保留。
            let (old_tpl, old_bad) = old_snapshot
                .iter()
                .find(|x| x.url == u)
                .map(|x| (x.template.clone(), x.invalid))
                .unwrap_or_default();
            norm.push(WorkerMirror {
                url: u,
                on: w.on,
                template: if w.template.is_empty() { old_tpl } else { w.template },
                invalid: w.invalid || old_bad,
            });
        }
        let added: Vec<String> = norm
            .iter()
            .map(|w| w.url.clone())
            .filter(|u| !old_snapshot.iter().any(|o| o.url == *u))
            .collect();
        guard.worker_mirrors = norm;
        (added, old_snapshot)
    };
    if let Err(e) = save() {
        // 落盘失败回滚内存，与开关写法同语义。
        state().worker_mirrors = old_snapshot;
        return Err(e);
    }
    Ok(result)
}

/// 写入单条镜像的用法模板（探测命中时调用）并落盘。
pub fn set_mirror_template(url: &str, template: String) {
    update_mirror(url, |w| {
        w.template = template;
        w.invalid = false;
    });
}

/// 探测失败：标红、不进镜像链，不改模板。
pub fn set_mirror_invalid(url: &str, bad: bool) {
    update_mirror(url, |w| w.invalid = bad);
}

fn update_mirror(url: &str, f: impl FnOnce(&mut WorkerMirror)) {
    let u = url.trim().trim_end_matches('/');
    {
        let mut g = state();
        // 全程持锁原地改，避免并发保存的条目被整表回退。
        let Some(w) = g.worker_mirrors.iter_mut().find(|w| w.url == u) else {
            return;
        };
        f(w);
    }
    save_logged();
}

/// 分诊表当前代际（供 intent 缓存判断重建）。
pub fn intent_generation() -> u64 {
    INTENT_GEN.load(std::sync::atomic::Ordering::Relaxed)
}

/// 总机分诊表：读回四键模式清单（供 intent 匹配）。
pub fn intent_rows() -> Vec<(String, Vec<String>)> {
    state()
        .intent_table
        .iter()
        .map(|r| (r.intent.clone(), r.patterns.clone()))
        .collect()
}

/// 查域名压缩能力："br"/"gzip"/"none" 三态；查不到即"不知道"（Any）。
pub fn encoding_of(host: &str) -> Encoding {
    let h = host.to_ascii_lowercase();
    match state().encoding_table.get(&h).map(|s| s.as_str()) {
        Some("br") => Encoding::Br,
        Some("gzip") => Encoding::Gzip,
        Some("none") => Encoding::None,
        _ => Encoding::Any,
    }
}

/// 仅改内存表、不落盘：仅在"不知道"时写，去重、不覆盖已有值。返回是否新记。
fn record_encoding(host: &str, enc: Encoding) -> bool {
    let value = match enc {
        Encoding::Br => "br",
        Encoding::Gzip => "gzip",
        Encoding::None => "none",
        Encoding::Any => return false, // 没有结论不记
    };
    let h = host.to_ascii_lowercase();
    let mut g = state();
    // 已有结论（含用户手填）不覆盖——既去重又防覆盖。
    if g.encoding_table.contains_key(&h) {
        return false;
    }
    g.encoding_table.insert(h, value.to_string());
    true
}

/// 观察记表：内存写入后原子落盘。返回是否真的记了新值（供日志）。
pub fn note_encoding(host: &str, enc: Encoding) -> bool {
    if !record_encoding(host, enc) {
        return false;
    }
    save_logged();
    true
}

/// 测试专用：只改内存不落盘（避免测试写真实 settings.json）。
#[cfg(test)]
pub fn note_encoding_in_memory(host: &str, enc: Encoding) -> bool {
    record_encoding(host, enc)
}

/// 测试专用：取默认分诊表行（跨模块测试用）。
#[cfg(test)]
pub fn default_intent_rows_for_test() -> Vec<IntentRow> {
    default_intent_rows()
}

/// 测试专用：整体替换分诊表（隔离用，不落盘）。
#[cfg(test)]
pub fn set_intent_rows(rows: Vec<IntentRow>) {
    state().intent_table = rows;
    INTENT_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// 测试专用：清空压缩能力表（隔离用，不落盘）。
#[cfg(test)]
pub fn clear_encoding_table() {
    state().encoding_table.clear();
}

/// 测试专用：写一条压缩能力（隔离用，不落盘）。
#[cfg(test)]
pub fn set_encoding_for_test(host: &str, value: &str) {
    state()
        .encoding_table
        .insert(host.to_ascii_lowercase(), value.to_string());
}

#[cfg(test)]
#[path = "tests/settings.rs"]
mod tests;
