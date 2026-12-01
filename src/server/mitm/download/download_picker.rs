//! h1.1 下载通道优选机器人：镜像的一切归这里（链清单、URL 模板/占位符填充、
//! 请求构造（剥身份头、注入镜像 UA）、响应校验、用法试探），更是有主动性的
//! 下载通道优选机器人——另一个模块（download 门）收总机 URL 后向它申请：
//!   · 建连（rally）：每家启用镜像 1 条 h1.1 + 直连 1 条 h1.1 并发拨号，
//!     2.5s 收割窗、提前建完提前收；
//!   · 优选：每条活通道按 URL 发零字节请求（Range 0-0）量爬坡；第一名出
//!     结果后只等 200ms 收尾窗，窗内爬完的都收，窗到点没爬完的直接掐断
//!     （慢腿不值得等、更不值得进存货，真缺通道时补拨现拨），存活者爬升序
//!     排名；
//!   · 交付：爬坡序交货（无 Range 要 1 条爬坡最短的；有 Range 每分片领 1 条）；
//!     爬坡等价（差 ≤400ms）的通道视为同档，窗内按来源均衡发放——每个来源
//!     提供的通道都被轮到，不闷头耗死一家；
//!   · 待机：交付后存货保留，门随时加单（切尾/救援/新分片），存货空才补拨。
use crate::pool::dial::{self, Dialed};
use crate::server::upstream;
use crate::server::protocol::{self, BoxBody};
use crate::server::upstream::{stream_on_h1, BROWSER_UA as MIRROR_UA, H1Upstream};
use crate::util::LogFn;
use http_body_util::BodyExt;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 下载门镜像链归属域：媒体 CDN 四域 + release 资产两域。
/// release 请求归属 release-assets（302 落点），直击时归属 objects 本身；
/// 其余域（raw/gist/avatars 等普通流量）无镜像概念，查链一律空。
const CHAIN_HOSTS: &[&str] = &[
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "media.githubusercontent.com",
    "camo.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// 下载门镜像链：直接查 settings.json 注册表（唯一真源），
/// 筛出显示开启且未标红的镜像当扁平名单；域不在归属列表 = 空链。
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

/// 镜像响应头预算 5s，体流式。
const MIRROR_HEAD_TIMEOUT: Duration = Duration::from_secs(5);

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
    // h1.1 裸 SendRequest 不自动生成 Host（legacy client 才会）：按目标 URL
    // 显式注入。缺 Host 时 CF 直接 400、github.com 301 重定向回原 URL 死循环。
    if let Some(host) = url
        .split_once("://")
        .map(|(_, r)| r)
        .and_then(|r| r.split('/').next())
    {
        builder = builder.header(http::header::HOST, host);
    }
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

// ───────────────────────── h1.1 下载通道优选机器人 ─────────────────────────

/// 直连腿跟跳上限。
const MAX_REDIRECTS: usize = 3;

/// URL 的 scheme://host 部分。
fn origin_of(url: &str) -> Option<&str> {
    let start = url.find("://")? + 3;
    let end = start + url[start..].find('/')?;
    Some(&url[..end])
}

/// 跳转地址解析：绝对 URL 原样用，相对路径贴到当前地址的 origin。
fn resolve_location(base: &str, loc: &str) -> Result<String, String> {
    let loc = loc.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Ok(loc.to_string());
    }
    origin_of(base)
        .map(|o| format!("{o}{loc}"))
        .ok_or_else(|| format!("无法解析跳转地址: {loc}"))
}

/// 跳转地址里的 host（小写）。
fn host_of(url: &str) -> Result<String, String> {
    let o = origin_of(url).ok_or_else(|| format!("跳转地址无 host: {url}"))?;
    Ok(o.split_once("://").unwrap().1.to_lowercase())
}

/// 诊断用：请求行 + 头快照（值截 50 字符）。
fn req_dump(req: &hyper::Request<BoxBody>) -> String {
    let hs: Vec<String> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            format!(
                "{k}={}",
                String::from_utf8_lossy(v.as_bytes()).chars().take(50).collect::<String>()
            )
        })
        .collect();
    format!("{} {} H[{}]", req.method(), req.uri().host().unwrap_or("?"), hs.join(","))
}

/// 诊断用：响应体前 150 字符。
async fn body_snap(mut body: BoxBody) -> String {
    let mut buf: Vec<u8> = Vec::new();
    for _ in 0..4 {
        match body.frame().await {
            Some(Ok(f)) => {
                if let Some(d) = f.data_ref() {
                    buf.extend_from_slice(d);
                    if buf.len() >= 150 {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).chars().take(150).collect()
}

/// 建连收割窗：2.5s 到点收割已建成的，全建完提前收。
const BUILD_WINDOW: Duration = Duration::from_millis(2500);
/// 爬坡收尾窗：第一名出结果后再给 200ms，窗内爬完的算同档一起收；窗到点
/// 没爬完的通道直接掐断——差太多就是差，等它不如现拨。
const RAMP_TAIL_WINDOW: Duration = Duration::from_millis(200);
/// 镜像同站跟跳上限：CF 类镜像把未编码路径 307 到规范编码路径，跟一次即成。
const MIRROR_MAX_HOPS: usize = 1;
/// 加单补拨收割窗：先建先用，窗内全灭交空。
const TOPUP_WINDOW: Duration = Duration::from_millis(1500);
/// 单资产在外通道硬顶（发放+补拨合计），防切尾/救援失控。
pub(crate) const MAX_CHANNELS: usize = 16;
/// 存货键容量：下载资产数量有限，纯防胀（超限整盘清空）。
const STOCK_CAP: usize = 32;

/// TCP 层拨号失败判据（进死亡退避用）：与串发同口径。TLS/ALPN 协商失败
/// 不算——那是 IP 活着但不肯谈 h1.1，别把它错杀出 h2 候选。
fn h1_dial_ip_dead(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        TimedOut | ConnectionRefused | ConnectionReset | ConnectionAborted
    )
}
/// 存货闲置回收：超时未动的整键清掉（通道 Drop 即断连）。
const STOCK_IDLE: Duration = Duration::from_secs(600);

/// 一条 h1.1 下载通道：镜像名（None = 直连）+ 连接句柄。
/// 直连腿跟跳后 resolved 记跳终点 URL，后续请求直打终点不再重跳。
/// ramp = 零字节实测爬坡（请求发出→首字节时延）；补拨通道未测 = None。
pub(crate) struct Channel {
    pub(crate) name: Option<String>,
    pub(crate) resolved: Option<String>,
    pub(crate) up: H1Upstream,
    pub(crate) ramp: Option<Duration>,
}

impl Channel {
    pub(crate) fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("直连")
    }
}

/// 存货条目：爬坡序通道 + 在外计数（发放 +1 / 归栈或销毁 -1）+ 最近动过时刻。
/// served = 各来源历史发放次数（爬坡等价窗内轮转均衡用）。
struct StockEntry {
    chans: Vec<Channel>,
    handed: usize,
    touched: Instant,
    served: HashMap<String, usize>,
}

fn stock() -> &'static Mutex<HashMap<String, StockEntry>> {
    static S: OnceLock<Mutex<HashMap<String, StockEntry>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 闲置回收 + 防胀：超时条目整键清掉，键数超限整盘清空。
fn sweep(g: &mut HashMap<String, StockEntry>) {
    g.retain(|_, e| e.touched.elapsed() < STOCK_IDLE || e.handed > 0);
    if g.len() >= STOCK_CAP {
        g.clear();
    }
}

/// 归栈（分片自然跑完、连接还活着）：插到队尾（爬坡序先耗尽前面的）。
pub(crate) fn restock(key: &str, ch: Channel) {
    let mut g = stock().lock().unwrap();
    sweep(&mut g);
    let e = g.entry(key.to_string()).or_insert(StockEntry {
        chans: Vec::new(),
        handed: 0,
        touched: Instant::now(),
        served: HashMap::new(),
    });
    e.touched = Instant::now();
    e.handed = e.handed.saturating_sub(1);
    if e.chans.len() < MAX_CHANNELS {
        e.chans.push(ch);
    }
    // 超顶的通道直接 Drop（断连），不入栈。
}

/// 整批入柜（rally 产出的爬坡序清单，原序保留——队首最快，下个领货即得）。
pub(crate) fn stock_put(key: &str, chans: Vec<Channel>) {
    if chans.is_empty() {
        return;
    }
    let mut g = stock().lock().unwrap();
    sweep(&mut g);
    let e = g.entry(key.to_string()).or_insert(StockEntry {
        chans: Vec::new(),
        handed: 0,
        touched: Instant::now(),
        served: HashMap::new(),
    });
    e.touched = Instant::now();
    for c in chans {
        if e.chans.len() < MAX_CHANNELS {
            e.chans.push(c);
        }
        // 超顶的通道直接 Drop（断连），不入柜。
    }
}

/// 爬坡等价窗：与队首爬坡差 ≤200ms 的通道视为同档——首字节时延这点差对
/// MB 级传输没有感知差，来源不同也不影响体感；窗内按来源均衡发放，窗外
/// 严格爬坡序（明显更快的先走）。
const EQUIV_TOL: Duration = Duration::from_millis(200);

/// 等价窗选源（纯逻辑）：ramps 需已按爬坡升序排好（None 殿后），返回应取
/// 的下标。窗 = 与队首爬坡差 ≤EQUIV_TOL 的前缀；窗内取历史发放最少的来源
/// （并列取爬坡序靠前的），保证每个来源提供的通道都被均衡消耗；全未测
/// 爬坡（补拨腿）视为全等价。
fn balanced_index(
    ramps: &[Option<Duration>],
    labels: &[&str],
    served: &HashMap<String, usize>,
) -> usize {
    let win = match ramps.first().copied().flatten() {
        Some(best) => ramps
            .iter()
            .take_while(|r| match *r {
                Some(d) => *d <= best + EQUIV_TOL,
                None => false,
            })
            .count()
            .max(1),
        None => ramps.len(),
    };
    let mut pick = 0usize;
    let mut min_served = usize::MAX;
    for i in 0..win {
        let n = served.get(labels[i]).copied().unwrap_or(0);
        if n < min_served {
            pick = i;
            min_served = n;
        }
    }
    pick
}

/// 领取 n 条（爬坡序 + 等价窗内来源均衡）；只吃存货，不拨号——补拨走 topup。
pub(crate) fn take(key: &str, n: usize) -> Vec<Channel> {
    let mut g = stock().lock().unwrap();
    sweep(&mut g);
    let Some(e) = g.get_mut(key) else {
        return Vec::new();
    };
    e.touched = Instant::now();
    let mut out = Vec::new();
    for _ in 0..n {
        if e.chans.is_empty() {
            break;
        }
        let idx = pick_balanced(e);
        let ch = e.chans.remove(idx);
        e.handed += 1;
        *e.served.entry(ch.label().to_string()).or_insert(0) += 1;
        out.push(ch);
    }
    out
}

/// 选取前按爬坡重排（归栈插队尾会打乱序，None 爬坡殿后），再走等价窗选源。
fn pick_balanced(e: &mut StockEntry) -> usize {
    e.chans.sort_by(|a, b| match (&a.ramp, &b.ramp) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    let ramps: Vec<Option<Duration>> = e.chans.iter().map(|c| c.ramp).collect();
    let labels: Vec<&str> = e.chans.iter().map(|c| c.label()).collect();
    balanced_index(&ramps, &labels, &e.served)
}

/// 非阻塞取一条闲通道（门内切尾用）：存货空 = None，绝不拨号。
pub(crate) fn try_spare(key: &str) -> Option<Channel> {
    take(key, 1).into_iter().next()
}

/// 销毁在外通道（失效/被切/被救援替换）：计数 -1，通道 Drop 即断连。
pub(crate) fn retire(key: &str) {
    if let Some(e) = stock().lock().unwrap().get_mut(key) {
        e.touched = Instant::now();
        e.handed = e.handed.saturating_sub(1);
    }
}

/// 直连 h1.1 通道串发：游标起步逐个试（一次只拨一条，无并发），成功驻留游标/
/// 失败前移，TCP 层死进死亡退避（TLS 失败不误杀）；收满 want 条或窗到点即收
/// （收多少算多少），名单走完也算完。名单已滤坏边与退避中的 IP，游标驻留 IP
/// 置顶、其余表序。表外 host（跟跳落点如 S3）无候选或全灭：真名 SNI 直拨兜底。
async fn direct_h1_rally(host: &str, want: usize, window: Duration, log: &LogFn) -> Vec<Channel> {
    let deadline = Instant::now() + window;
    let mut cands = crate::pool::dial_candidates(host);
    // 游标驻留 IP 置顶，其余保持表序。
    if let Some(cur) = crate::pool::serial_cursor_ip(host) {
        if let Some(pos) = cands.iter().position(|t| t.ip == cur) {
            let c = cands.remove(pos);
            cands.insert(0, c);
        }
    }
    let mut out: Vec<Channel> = Vec::new();
    let mut tried = 0usize;
    for t in &cands {
        if out.len() >= want || Instant::now() >= deadline {
            break; // 收满或窗到点：收多少算多少
        }
        // 同 IP 全进程至多一条腿在拨：被占让位下一个。
        if !crate::pool::claim_dial(&t.ip) {
            continue;
        }
        tried += 1;
        let t0 = Instant::now();
        let r = dial::dial_one(&t.ip, &t.verify, true).await; // 全局闸门内 TCP+TLS
        crate::pool::release_dial(&t.ip);
        let dt = t0.elapsed().as_millis();
        match r {
            Ok(Dialed::Tls(tls)) => {
                crate::pool::cursor_note(host, &t.ip, true); // 成功驻留游标+清退避
                (log)(&format!(
                    "[直连腿] {host} 试 {} 成功 {dt}ms [{tried}/{}]",
                    t.ip,
                    cands.len()
                ));
                match upstream::h1_from_dialed(host, Dialed::Tls(tls)).await {
                    Ok(up) => out.push(Channel { name: None, resolved: None, up, ramp: None }),
                    Err(e) => (log)(&format!("[直连腿] {host} {} h1 握手失败: {e}", t.ip)),
                }
            }
            Ok(Dialed::Plain(_)) => unreachable!("tls_handshake=true 恒回 Tls"),
            Err(e) => {
                crate::pool::cursor_note(host, &t.ip, false); // 失败前移游标
                if h1_dial_ip_dead(&e) {
                    crate::pool::note_dead(&t.ip); // TCP 层死进退避
                }
                (log)(&format!(
                    "[直连腿] {host} 试 {} 失败({e}) {dt}ms [{tried}/{}]",
                    t.ip,
                    cands.len()
                ));
            }
        }
    }
    if out.len() < want && tried > 0 {
        (log)(&format!(
            "[直连腿] {host} 串发窗到点/名单走完, 收 {} 条(要 {want})",
            out.len()
        ));
    }
    if out.is_empty() && want > 0 {
        match dial::dial_h1(host, host).await {
            Ok(tls) => match upstream::h1_from_dialed(host, Dialed::Tls(tls)).await {
                Ok(up) => {
                    (log)(&format!("[直连腿] {host} 表内无赢家, 真名直拨兜底"));
                    out.push(Channel { name: None, resolved: None, up, ramp: None });
                }
                Err(e) => (log)(&format!("[直连腿] {host} 真名兜底 h1 握手失败: {e}")),
            },
            Err(e) => (log)(&format!("[直连腿] {host} 真名兜底拨号失败: {e}")),
        }
    }
    out
}

/// 镜像 h1.1 通道腿：TLS 拨号（ALPN 只报 http/1.1）→ h1 握手。
/// 链条目是带 scheme 的完整串，拨号用裸域名，name 保留全串（模板查找与日志用它）。
async fn mirror_h1_channel(
    m: String,
    tx: tokio::sync::mpsc::Sender<Result<Channel, String>>,
) {
    let bare = m
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();
    let r = async {
        // 镜像腿必须带 SNI（CF 多租户缺 SNI 直接拒 ClientHello）。
        let tls = dial::dial_h1_named(&bare, crate::config::TCP_CONNECT_TIMEOUT_MS, crate::config::TLS_HANDSHAKE_TIMEOUT_MS)
            .await
            .map_err(|e| format!("{m} h1.1 拨号失败: {e}"))?;
        let up = upstream::h1_from_dialed(&bare, Dialed::Tls(tls)).await?;
        Ok::<Channel, String>(Channel { name: Some(m), resolved: None, up, ramp: None })
    }
    .await;
    let _ = tx.send(r).await;
}

/// 建连+优选（主动性主场）：并发建全套 h1.1（每家启用镜像 1 条 + 直连 1 条），
/// 2.5s 收割窗提前建完提前收；然后每条活通道按 URL 发零字节请求（Range 0-0）
/// 量爬坡，爬坡升序排名交货。全灭交空清单（调用方置熔断交回总机兜底）。
pub(crate) async fn rally(
    host: &str,
    chain_host: &str,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Vec<Channel> {
    let chain = mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(chain.len() + 1);
    let mut total = 0usize;
    for m in &chain {
        let m = m.clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_h1_channel(m, tx2));
        total += 1;
    }
    {
        let host = host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let r = match direct_h1_rally(&host, 1, BUILD_WINDOW, &log2).await.pop() {
                Some(c) => Ok(c),
                None => Err(format!("{host} 直连腿串发全灭")),
            };
            let _ = tx2.send(r).await;
        });
        total += 1;
    }
    drop(tx);
    let deadline = Instant::now() + BUILD_WINDOW;
    let mut built = Vec::new();
    let mut failed = 0usize;
    let mut leg_errs: Vec<String> = Vec::new();
    while built.len() + failed < total {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break; // 收割窗到点
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => built.push(ch),
            Ok(Some(Err(e))) => {
                failed += 1;
                if leg_errs.len() < 5 {
                    leg_errs.push(e);
                }
            }
            Ok(None) => break,
            Err(_) => break, // 窗耗尽收割
        }
    }
    // 建腿失败明细（镜像腿拨号原本全程静默，死没死、为什么死全靠这行）。
    if !leg_errs.is_empty() {
        (log)(&format!(
            "[优选] {host} 建腿失败 {failed}: {}",
            leg_errs.join("; ")
        ));
    }
    if built.is_empty() {
        return Vec::new();
    }
    // 零字节爬坡优选：并发探测全部；第一名出结果后只开 200ms 收尾窗，窗内
    // 爬完的都收，窗到点还没爬完的直接掐断（连接随任务 Drop 断连）——慢腿
    // 不值得等，更不值得进存货，真缺通道时补拨现拨。
    let (ptx, mut prx) = tokio::sync::mpsc::channel(built.len());
    for mut ch in built {
        let Ok(probe) = clone_with_range(out, "bytes=0-0") else {
            continue; // 探针构造失败（不至于发生）：这条腿不测了
        };
        let orig = orig_url.to_string();
        let log2 = log.clone();
        let ptx2 = ptx.clone();
        tokio::spawn(async move {
            let r = probe_owned(&mut ch, probe, &orig, &log2).await;
            let _ = ptx2.send((ch, r)).await;
        });
    }
    drop(ptx);
    let mut ranked: Vec<Channel> = Vec::new();
    let mut tail_deadline: Option<Instant> = None;
    let hard = Instant::now() + FIRST_BYTE_BUDGET; // 第一名的硬顶
    loop {
        let left = match tail_deadline {
            Some(t) => t.saturating_duration_since(Instant::now()),
            None => hard.saturating_duration_since(Instant::now()),
        };
        if left.is_zero() {
            break; // 收尾窗到点：其余掐断
        }
        match tokio::time::timeout(left, prx.recv()).await {
            Ok(Some((ch, Ok(())))) => {
                if tail_deadline.is_none() {
                    tail_deadline = Some(Instant::now() + RAMP_TAIL_WINDOW);
                }
                ranked.push(ch);
            }
            Ok(Some((ch, Err(e)))) => {
                let label = ch.label().to_string();
                drop(ch); // 掐断，连接随 Drop 断连
                (log)(&format!("[优选] {label} 零字节优选失败({e}), 淘汰"));
            }
            Ok(None) | Err(_) => break, // 全收完 / 窗到点收割
        }
    }
    ranked.sort_by_key(|c| c.ramp.unwrap_or_default());
    let table = ranked
        .iter()
        .map(|c| format!("{} {}ms", c.label(), c.ramp.unwrap_or_default().as_millis()))
        .collect::<Vec<_>>()
        .join(", ");
    (log)(&format!("[优选] {host} 爬坡排名: {table}"));
    ranked
}

/// 零字节优选：按 URL 发 Range: bytes=0-0，头+首字节到手即量出爬坡；
/// 体只有 1 字节，读到 EOF（连接 keep-alive 可复用，通道存活）。
/// 不支持 Range 的腿（回 200 整文件）在校验处直接淘汰——对续传/切尾无用。
async fn probe_owned(
    ch: &mut Channel,
    probe: hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Result<(), String> {
    let t0 = Instant::now();
    let (resp, resolved) = fetch_on_chan(ch, &probe, orig_url, log).await?;
    if let Some(url) = resolved {
        ch.resolved = Some(url);
    }
    if no_body_resp(&resp) {
        ch.ramp = Some(t0.elapsed());
        return Ok(());
    }
    let (parts, mut body) = resp.into_parts();
    let _ = parts; // 头已校验，探测只关心爬坡与体收尾
    // 首字节预算内量爬坡。
    let first = tokio::time::timeout(FIRST_BYTE_BUDGET, body.frame()).await;
    match first {
        Err(_) => return Err("首字节预算超时".into()),
        Ok(None) => return Err("响应体提前结束(0B)".into()),
        Ok(Some(Err(e))) => return Err(format!("体流错误: {e}")),
        Ok(Some(Ok(f))) => {
            if f.data_ref().is_none() {
                return Err("首帧非数据帧".into());
            }
        }
    }
    ch.ramp = Some(t0.elapsed());
    // 0-0 只剩收尾帧：排干净连接才可复用；排不动连接废（通道随 Drop 断连）。
    match tokio::time::timeout(PROBE_DRAIN_BUDGET, drain_body(body)).await {
        Err(_) => Err("体排空超时".into()),
        Ok(Err(e)) => Err(format!("体排空错误: {e}")),
        Ok(Ok(())) => Ok(()),
    }
}

/// 零字节体排空：读到 EOF 为止（1 字节响应，几帧而已）。
async fn drain_body(
    mut body: BoxBody,
) -> Result<(), std::io::Error> {
    while let Some(f) = http_body_util::BodyExt::frame(&mut body).await {
        f?;
    }
    Ok(())
}

const FIRST_BYTE_BUDGET: Duration = Duration::from_secs(5);
const PROBE_DRAIN_BUDGET: Duration = Duration::from_secs(3);

/// 纯头响应（204/304/Content-Length: 0）没有数据阶段。
pub(crate) fn no_body_resp(resp: &hyper::Response<BoxBody>) -> bool {
    matches!(
        resp.status(),
        http::StatusCode::NO_CONTENT | http::StatusCode::NOT_MODIFIED
    ) || resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        == Some("0")
}

/// 克隆客户端请求并覆盖 Range 头（零字节探测用）。
pub(crate) fn clone_with_range(
    out: &hyper::Request<BoxBody>,
    range: &str,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut b = hyper::Request::builder().method(out.method()).uri(out.uri());
    for (k, v) in out.headers() {
        if k != http::header::RANGE {
            b = b.header(k, v);
        }
    }
    b.header(http::header::RANGE, range)
        .body(protocol::empty_body())
        .map_err(|e| e.to_string())
}

/// 镜像同站跳转解析：相对路径贴到当前 origin；绝对 URL 必须同 host——
/// 跨站是镜像把我们甩给别人，不跟。
fn same_site_redirect(cur: &str, loc: &str) -> Result<String, String> {
    let loc = loc.trim();
    let cur_host = host_of(cur)?;
    if loc.starts_with("http://") || loc.starts_with("https://") {
        if host_of(loc)? == cur_host {
            return Ok(loc.to_string());
        }
        return Err(format!("跨站跳转 {loc} 不跟"));
    }
    if !loc.starts_with('/') {
        return Err(format!("不认的相对跳转 {loc}"));
    }
    let origin = origin_of(cur).ok_or_else(|| format!("当前地址无 origin: {cur}"))?;
    Ok(format!("{origin}{loc}"))
}

/// 在通道上发请求（门取货后的真实请求 / 零字节探测共用）。
/// 镜像通道同站 3xx 手动跟 1 跳（CF 类镜像把未编码路径 307 到规范编码
/// 路径，服务端不代跟）；直连通道手动跟 3xx（最多 3 跳，逐跳换血通道句柄）。
/// 返回 (响应, 跟跳终点 URL)：跟过跳或 resolved 有变时给出。
pub(crate) async fn fetch_on_chan(
    ch: &mut Channel,
    out: &hyper::Request<BoxBody>,
    orig_url: &str,
    log: &LogFn,
) -> Result<(hyper::Response<BoxBody>, Option<String>), String> {
    let had_range = out.headers().get("range").is_some();
    if let Some(m) = &ch.name {
        let mut cur = mirror_url(m, orig_url);
        let mut hops = 0usize;
        loop {
            let req = request_for_url(out, &cur)?;
            let dump = req_dump(&req);
            let resp = match stream_on_h1(&mut ch.up, req, MIRROR_HEAD_TIMEOUT).await {
                Ok(r) => r,
                Err(e) => return Err(format!("{e}; 请求[{dump}]")),
            };
            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| format!("状态 {} 缺 location", resp.status()))?;
                let next = same_site_redirect(&cur, loc)?;
                hops += 1;
                if hops > MIRROR_MAX_HOPS {
                    return Err(format!("镜像跟跳超限({MIRROR_MAX_HOPS}), 终点 {next}"));
                }
                (log)(&format!(
                    "[优选] 镜像跟跳 {} -> {} (第 {hops} 跳)",
                    resp.status(),
                    host_of(&next).unwrap_or_else(|_| next.clone())
                ));
                cur = next;
                continue;
            }
            if let Err(e) = validate_leg(had_range, &resp, out) {
                // 诊断：带请求头快照与响应片段（失败腿随即淘汰，连接毒化无妨）。
                let (parts, body) = resp.into_parts();
                let mut snap = format!("{} H[", parts.status);
                for (k, v) in parts.headers.iter() {
                    snap.push_str(&format!(
                        "{k}={},",
                        String::from_utf8_lossy(v.as_bytes()).chars().take(40).collect::<String>()
                    ));
                }
                snap.push(' ');
                snap.push_str(&body_snap(body).await);
                return Err(format!("{e}; 请求[{dump}] 响应[{snap}]"));
            }
            return Ok((resp, None));
        }
    }
    // 直连通道：从起点（登记过的跳终点或原 URL）出发，3xx 手动跟跳。
    let mut cur_url = ch.resolved.clone().unwrap_or_else(|| orig_url.to_string());
    let mut hops = 0usize;
    // 跳转入口不接 Range：github.com /releases/download 带 Range 直接 400，
    // 剥掉重发一次拿 302；跟到落点后照常带 Range、照常校验 206。
    let mut entry_range_stripped = false;
    loop {
        let mut req = request_for_url(out, &cur_url)?;
        if entry_range_stripped {
            req.headers_mut().remove(http::header::RANGE);
        }
        let resp = stream_on_h1(&mut ch.up, req, MIRROR_HEAD_TIMEOUT).await?;
        if resp.status() == http::StatusCode::BAD_REQUEST
            && had_range
            && hops == 0
            && !entry_range_stripped
        {
            entry_range_stripped = true;
            (log)(&format!("[优选] 直连入口拒 Range(400), 剥 Range 重试 {cur_url}"));
            continue;
        }
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("状态 {} 缺 location", resp.status()))?;
            if hops >= MAX_REDIRECTS {
                return Err(format!("跟跳超限({MAX_REDIRECTS} 跳, 终点 {cur_url})"));
            }
            let next = resolve_location(&cur_url, loc)?;
            let target = host_of(&next)?;
            let mut hop_ch = direct_h1_rally(&target, 1, BUILD_WINDOW, log)
                .await
                .pop()
                .ok_or_else(|| format!("{target} 跟跳建腿失败"))?;
            std::mem::swap(&mut ch.up, &mut hop_ch.up); // 通道句柄换血，旧连接随 Drop 断连
            hops += 1;
            (log)(&format!("[优选] 直连跟跳 {} -> {target} (第 {hops} 跳)", resp.status()));
            cur_url = next;
            continue;
        }
        validate_leg(had_range, &resp, out)?;
        let upd = if hops > 0 || ch.resolved.as_deref() != Some(cur_url.as_str()) {
            Some(cur_url)
        } else {
            None
        };
        return Ok((resp, upd));
    }
}

/// 腿响应校验：非 3xx、非 HTML；带 Range 必须 206；206 刀口必须对得上请求。
fn validate_leg(
    had_range: bool,
    resp: &hyper::Response<BoxBody>,
    out: &hyper::Request<BoxBody>,
) -> Result<(), String> {
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    validate_mirror_response(had_range, resp.status().as_u16(), ct)?;
    let req_range = out
        .headers()
        .get("range")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Some(e) = stream_start_mismatch(req_range.as_deref(), resp) {
        return Err(e);
    }
    Ok(())
}

/// 加单补拨（存货空了现场拨）：镜像轮转 + 直连混编 n 条，先建先用；
/// 未测爬坡 = None，门领货时它们排在存货（已测）之后自然形成先后。
/// 在外通道顶到硬顶就少拨或不拨。
pub(crate) async fn topup(
    key: &str,
    host: &str,
    chain_host: &str,
    n: usize,
    log: &LogFn,
) -> Vec<Channel> {
    let budget = MAX_CHANNELS.saturating_sub(
        stock().lock().unwrap().get(key).map(|e| e.handed).unwrap_or(0),
    );
    let n = n.min(budget);
    if n == 0 {
        return Vec::new();
    }
    let chain = mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Channel, String>>(n);
    // 直连份额开一场全量竞速收满（原每腿各开一场，输家已建成的连接全扔）；
    // 无镜像配置时全走直连。
    let direct_n = if chain.is_empty() { n } else { n.div_ceil(2) };
    {
        let host = host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            for ch in direct_h1_rally(&host, direct_n, TOPUP_WINDOW, &log2).await {
                let _ = tx2.send(Ok(ch)).await;
            }
        });
    }
    for i in 0..(n - direct_n) {
        let m = chain[i % chain.len()].clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_h1_channel(m, tx2));
    }
    drop(tx);
    let deadline = Instant::now() + TOPUP_WINDOW;
    let mut out = Vec::new();
    while out.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => {
                out.push(ch);
            }
            Ok(Some(Err(e))) => (log)(&e),
            Ok(None) | Err(_) => break,
        }
    }
    if let Some(e) = stock().lock().unwrap().get_mut(key) {
        e.touched = Instant::now();
        e.handed += out.len();
    }
    out
}

/// 救援快拨：并发发车（全链镜像 + 直连），先建先用；窗内全灭算失败。
/// 用途：存货空且等不起 topup 全窗时单要一条。
pub(crate) async fn fast_leg(host: &str, chain_host: &str, log: &LogFn) -> Result<Channel, String> {
    let chain = mirror_chain(chain_host);
    let (tx, mut rx) = tokio::sync::mpsc::channel(chain.len() + 1);
    for m in &chain {
        let m = m.clone();
        let tx2 = tx.clone();
        tokio::spawn(mirror_h1_channel(m, tx2));
    }
    {
        let host = host.to_string();
        let log2 = log.clone();
        let tx2 = tx.clone();
        tokio::spawn(async move {
            let r = match direct_h1_rally(&host, 1, TOPUP_WINDOW, &log2).await.pop() {
                Some(c) => Ok(c),
                None => Err(format!("{host} 直连腿串发全灭")),
            };
            let _ = tx2.send(r).await;
        });
    }
    drop(tx);
    let deadline = Instant::now() + TOPUP_WINDOW;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(Ok(ch))) => return Ok(ch),
            Ok(Some(Err(e))) => {
                (log)(&e);
                continue;
            }
            _ => break,
        }
    }
    Err(format!("救援通道拨号全灭({chain_host})"))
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
#[path = "../../../tests/server/mitm/download_picker.rs"]
mod tests;
