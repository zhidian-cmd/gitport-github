//! 通用分片拉取器：总机送来的资产单，给 URL 还完整内容；h2 通道并发拉满换速度。
//! use_h1 名单域（viewscreen：服务端 h2 单连接并发流受限，实验锁定）走 Leg::H1——
//! 每段一条 h1 连接用完即弃不进池，其余域 Leg::H2 骑池通道。
//! 做法：128KB 初片探大小兼 1 号分片，剩余等分并发开流，到齐合并不落盘；重试一次仍败回 502。
use super::store;
use super::super::plain_502;
use crate::robot::{serial_dial_skip, DialProto, DialSkip};
use crate::server::mitm::download::cache::check_sequential;
use crate::server::upstream::{self, BoxBody, Incoming};
use crate::util::LogFn;
use bytes::Bytes;
use http::StatusCode;

/// 段粒度：初片与续段统一按此切。
const SEGMENT_BYTES: u64 = 128 * 1024;
const HEAD_STALL_SECS: u64 = 30;
const BODY_STALL_SECS: u64 = 30;

/// 段数 = 剩余 ÷ 粒度向上取整，无上限。
fn strand_count(remaining: u64) -> u64 {
    remaining.div_ceil(SEGMENT_BYTES)
}

/// h1 直拨名单：该域分片每段一条 h1 连接（服务端 h2 单连接并发流受限，实验锁定）。
fn use_h1(host: &str) -> bool {
    host == "viewscreen.githubusercontent.com"
}

/// 门入口：接管拉取，成功回完整内容响应，失败回 502。返回 (响应, 路由名)——
/// 库存命中/在途合并记 "store"，其余记 "shard"。
pub(in crate::server::mitm) async fn serve(
    log: &LogFn,
    req: &hyper::Request<Incoming>,
    host: &str,
) -> (axum::response::Response<BoxBody>, &'static str) {
    let path = super::super::path_of(req.uri());
    let url = format!("https://{host}{path}");
    let referer = req
        .headers()
        .get("referer")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let conds: Vec<(String, String)> = ["if-none-match", "if-modified-since"]
        .iter()
        .filter_map(|c| {
            req.headers()
                .get(*c)
                .and_then(|v| v.to_str().ok())
                .map(|v| (c.to_string(), v.to_string()))
        })
        .collect();
    if use_h1(host) {
        // h1 专路：不进池，初片与每段各拨一条自己的连接；条件请求照传（304 直回）。
        let fetched = fetch_retried(&Leg::H1 { host }, host, &url, referer.as_deref(), &conds, log)
            .await;
        (to_response(log, host, &path, fetched), "shard")
    } else if matches!(store::kind(host), Some(store::Kind::Assets)) {
        // ① 在途合并：已有任务就订阅同一份；没有就登记并派独立拉取任务。
        //    任务与请求解耦：浏览器中途掐断只丢等待者，拉取照常入库（下个访问者秒回）。
        //    （磁盘命中已前置到 take.rs 统一查。）
        let rx = match store::begin(&url) {
            store::Begin::Joined(rx) => rx,
            store::Begin::Started(rx) => {
                let (u, h, r, lg) = (url.clone(), host.to_string(), referer.clone(), log.clone());
                tokio::spawn(async move {
                    let res = match crate::pool::get_or_build(&h, &lg).await {
                        Ok((up, _)) => {
                            let leg = Leg::H2(up);
                            // 库存路径不带条件头：要全量 200 才好入库。
                            let out = fetch_retried(&leg, &h, &u, r.as_deref(), &[], &lg).await;
                            match out {
                                Ok((st, hdrs, body)) => {
                                    let p = path_of_url(&u);
                                    match store::put(&u, &h, st, &hdrs, &body) {
                                        Ok(_) => {
                                            if super::super::quiet::first_time("storeput", &p) {
                                                (lg)(&format!(
                                                    "[库存] {p} 后台拉取入库 ({}B)",
                                                    body.len()
                                                ));
                                            }
                                        }
                                        Err(e) => (lg)(&format!("[库存] {p} 入库失败({e})")),
                                    }
                                    Ok(store::Cached {
                                        status: st,
                                        hdrs,
                                        body,
                                    })
                                }
                                Err(e) => Err(e),
                            }
                        }
                        Err(e) => Err(format!("要通道失败: {e}")),
                    };
                    store::finish(&u, res);
                });
                rx
            }
        };
        // ② 等在途结果。
        let res = match store::wait(rx).await {
            Some(res) => res,
            None => Err("拉取任务消失".to_string()),
        };
        match res {
            Ok(c) => (cached_response(&c), "store"),
            Err(e) => {
                (log)(&format!("[分片] {host}{path} 拉取放弃({e})"));
                (plain_502(), "shard")
            }
        }
    } else {
        // 非 githubassets（camo 等）：原路直取，条件请求照传。
        match crate::pool::get_or_build(host, log).await {
            Ok((up, _fresh)) => {
                let leg = Leg::H2(up);
                let fetched = fetch_retried(&leg, host, &url, referer.as_deref(), &conds, log).await;
                (to_response(log, host, &path, fetched), "shard")
            }
            Err(e) => {
                (log)(&format!("[分片] {host}{path} 拉取放弃(要通道失败: {e})"));
                (plain_502(), "shard")
            }
        }
    }
}

/// H2 整单拉取 + 拒流重试：上游拒流(并发顶格/边缘减载)时通道压着在途流在排空，
/// 等 500ms 即有空位——原通道复用整单重试至多 3 次，不拆通道（拆了连带断开整条
/// 连接的全部在途流）。h1 无 h2 拒流语义，直拉。
async fn fetch_retried(
    leg: &Leg<'_>,
    host: &str,
    url: &str,
    referer: Option<&str>,
    conds: &[(String, String)],
    log: &LogFn,
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    let mut fetched = fetch_bytes(leg, log, url, referer, conds).await;
    if matches!(leg, Leg::H2(_)) {
        let path = path_of_url(url);
        let mut n = 0;
        loop {
            let refused = matches!(&fetched, Err(e) if e.contains("refused stream"));
            if !refused || n == 3 {
                break;
            }
            n += 1;
            (log)(&format!(
                "[分片] {host}{path} 上游拒流, 等 500ms 原通道重试({n}/3)"
            ));
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            fetched = fetch_bytes(leg, log, url, referer, conds).await;
        }
    }
    fetched
}

/// 资产整包拉取（存的后台重拉用）：池通道 + 拒流重试，不带条件头（要全量 200 入库）。
pub(in crate::server::mitm) async fn fetch_whole(
    url: &str,
    host: &str,
    log: &LogFn,
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    let (up, _) = crate::pool::get_or_build(host, log).await?;
    fetch_retried(&Leg::H2(up), host, url, None, &[], log).await
}

/// 拉取结果组装响应；失败留痕回 502。
fn to_response(
    log: &LogFn,
    host: &str,
    path: &str,
    fetched: Result<(u16, Vec<Vec<String>>, Bytes), String>,
) -> axum::response::Response<BoxBody> {
    match fetched {
        Ok((st, hdrs, body)) => {
            store::response_from_strings(st, &hdrs, body, None)
        }
        Err(e) => {
            (log)(&format!("[分片] {host}{path} 拉取放弃({e})"));
            plain_502()
        }
    }
}

/// 库存条目组装响应。
fn cached_response(c: &store::Cached) -> axum::response::Response<BoxBody> {
    store::response_from_strings(c.status, &c.hdrs, c.body.clone(), None)
}

fn path_of_url(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}

/// 分片拨腿：h2 骑池通道复用；h1 一段一条连接现拨用完即弃不进池。
enum Leg<'a> {
    /// 池通道：各段挤同一条 h2 连接（并发流受限的域走 H1）。
    H2(crate::pool::ledger::H2Upstream),
    /// h1 直拨：host 进串发候选选 IP，每段各拨一条。
    H1 { host: &'a str },
}

impl Leg<'_> {
    /// 路名标签（日志用）。
    fn tag(&self) -> &'static str {
        match self {
            Self::H2(_) => "",
            Self::H1 { .. } => "(h1)",
        }
    }

    /// 发一个请求：h2 骑池；h1 现拨一条新连接，用完即弃。
    async fn send(
        &self,
        req: hyper::Request<BoxBody>,
        log: &LogFn,
    ) -> Result<hyper::Response<BoxBody>, String> {
        match self {
            Self::H2(up) => upstream::h2_send(up, &req, &None::<Bytes>).await,
            Self::H1 { host } => {
                let dialed = serial_dial_skip(
                    DialSkip {
                        host,
                        tls_handshake: true,
                        proto: DialProto::H1,
                    },
                    Some(log),
                )
                .await
                .map_err(|e| format!("h1 拨号失败: {e}"))?
                .0;
                upstream::h1_send(dialed, req).await
            }
        }
    }
}

/// 拉取全程：腿(池通道/h1 直拨) → 初片探大小 → 按需开段 → 合并，返回 (状态, 头快照, 体)。
/// 响应组装在调用方（库存路径要入库后再组装）。conds 空表 = 不带条件请求头
/// （库存路径要拿全量 200 入库，不替浏览器做 304 舞）。
async fn fetch_bytes(
    leg: &Leg<'_>,
    log: &LogFn,
    url: &str,
    referer: Option<&str>,
    conds: &[(String, String)],
) -> Result<(u16, Vec<Vec<String>>, Bytes), String> {
    let name = url.rsplit('/').next().unwrap_or(url);
    // ② 初片请求：br + Range 首段；防盗链域（如 pximg）带上 Referer。
    let req2 = probe_request(url, referer, conds)?;
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(HEAD_STALL_SECS),
        leg.send(req2, log),
    )
    .await
    .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
    let (parts, body) = resp.into_parts();

    // ③ 304：浏览器条件请求命中（仅 conditional=true 路径），原样回（空体）。
    if parts.status == StatusCode::NOT_MODIFIED {
        let hdrs = replay_headers(&parts.headers, 0);
        return Ok((StatusCode::NOT_MODIFIED.as_u16(), hdrs, Bytes::new()));
    }
    // ④ 206：响应头免费探明总大小，按大小分流。
    if parts.status == StatusCode::PARTIAL_CONTENT {
        let (seg_end, total) = parse_content_range(parts.headers.get("content-range"))
            .ok_or_else(|| "content-range 不可读".to_string())?;
        if total <= SEGMENT_BYTES {
            // 小文件：初片收完即全文件，修头后回。
            let first = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
                .await
                .map_err(|e| format!("初片收体失败({e})"))?;
            if first.len() as u64 != seg_end + 1 {
                return Err(format!(
                    "初片长度不符(要 {}, 得 {})",
                    seg_end + 1,
                    first.len()
                ));
            }
            let hdrs = replay_headers(&parts.headers, first.len());
            (log)(&format!("[分片] {name} 初片即全部 ({}B)", first.len()));
            return Ok((StatusCode::OK.as_u16(), hdrs, first));
        }
        // 大文件：头一到就开段并发，不等初片收完——初片流继续收着当 1 号分片，
        // 与并发段同时跑（首包即切，省一整段 128KB 的串行等待）。
        let remaining = total - SEGMENT_BYTES;
        let strands = strand_count(remaining);
        (log)(&format!(
            "[分片] {name} 总 {total}B, 头到即开 {strands} 段并发{}",
            leg.tag()
        ));
        let enc = parts
            .headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut futs = Vec::with_capacity(strands as usize);
        let mut offset = SEGMENT_BYTES;
        for _ in 0..strands {
            let end = (offset + remaining.div_ceil(strands)).min(total) - 1;
            let (a, b) = (offset, end);
            offset = end + 1;
            futs.push(pull_range(
                leg,
                url,
                a,
                b,
                total,
                enc.as_deref(),
                referer,
                log,
            ));
        }
        // 初片与并发段同跑，两拨都收完才拼（错误语义不变：任何一段败整单败）。
        let (first_res, strand_res) = tokio::join!(
            collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS)),
            futures_util::future::join_all(futs)
        );
        let first = first_res.map_err(|e| format!("初片收体失败({e})"))?;
        if first.len() as u64 != seg_end + 1 {
            return Err(format!(
                "初片长度不符(要 {}, 得 {})",
                seg_end + 1,
                first.len()
            ));
        }
        let mut segs = vec![(0u64, first.to_vec())];
        for r in strand_res {
            match r {
                Ok(seg) => segs.push(seg),
                Err(e) => return Err(e),
            }
        }
        let full = assemble(segs, total)?;
        (log)(&format!(
            "[分片] {name} 合并完成 ({}B)",
            full.len()
        ));
        let hdrs = replay_headers(&parts.headers, full.len());
        return Ok((StatusCode::OK.as_u16(), hdrs, Bytes::from(full)));
    }
    // ⑤ 其余状态码（200 不理 Range / 404 等）：收体原样回。
    let collected = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
        .await
        .map_err(|e| format!("收体失败({e})"))?;
    let hdrs: Vec<Vec<String>> = super::super::snapshot_headers(&parts.headers, &[]);
    if parts.status == StatusCode::OK {
        (log)(&format!("[分片] {name} 整包 {}B (200)", collected.len()));
    }
    Ok((parts.status.as_u16(), hdrs, collected))
}

/// 逐帧收体：只设停滞界不设总时限，单帧停滞超时判装死（库存直答任务共用）。
pub(in crate::server::mitm) async fn collect_stall_bounded(
    mut body: BoxBody,
    stall: std::time::Duration,
) -> Result<Bytes, String> {
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(stall, http_body_util::BodyExt::frame(&mut body)).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(d) = frame.into_data() {
                    out.extend_from_slice(&d);
                }
            }
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(None) => return Ok(Bytes::from(out)),
            Err(_) => return Err(format!("体停滞超 {stall:?} 零帧, 判装死")),
        }
    }
}

/// content-range 解析：`bytes 0-262143/1234567` → (末偏移, 总长)；起点非 0 或不可读返回 None。
fn parse_content_range(v: Option<&hyper::header::HeaderValue>) -> Option<(u64, u64)> {
    let s = v?.to_str().ok()?;
    let rest = s.strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let total = total.trim().parse::<u64>().ok()?;
    let (a, b) = range.trim().split_once('-')?;
    let start = a.trim().parse::<u64>().ok()?;
    let end = b.trim().parse::<u64>().ok()?;
    (start == 0).then_some((end, total))
}

/// 回放头：成品按完整文件交付——剥分段痕迹，补全文件长度。
fn replay_headers(map: &hyper::HeaderMap, body_len: usize) -> Vec<Vec<String>> {
    let mut out = super::super::snapshot_headers(map, &["content-range", "content-length"]);
    out.push(vec!["content-length".to_string(), body_len.to_string()]);
    out
}

/// 初片请求构造（h1/h2 两路共用）：Range 首段；防盗链域带 Referer；
/// conds = 浏览器的条件请求头（304 舞），库存路径传空表（要全量 200 入库）。
fn probe_request(
    url: &str,
    referer: Option<&str>,
    conds: &[(String, String)],
) -> Result<hyper::Request<BoxBody>, String> {
    let mut extra: Vec<(&'static str, hyper::header::HeaderValue)> = vec![
        ("accept", hyper::header::HeaderValue::from_static("*/*")),
        ("accept-encoding", hyper::header::HeaderValue::from_static("br")),
    ];
    for (k, v) in conds {
        // 名字回映到 'static 字面量（conds 只会来自这两个固定头名）。
        let name: &'static str = if k == "if-modified-since" {
            "if-modified-since"
        } else {
            "if-none-match"
        };
        extra.push((
            name,
            hyper::header::HeaderValue::from_str(v)
                .map_err(|e| format!("条件头 {k} 构造失败: {e}"))?,
        ));
    }
    if let Some(r) = referer {
        extra.push((
            "referer",
            hyper::header::HeaderValue::from_str(r)
                .map_err(|e| format!("referer 头构造失败: {e}"))?,
        ));
    }
    upstream::get_range(url, 0, SEGMENT_BYTES - 1, extra)
}

/// 段请求构造（h1/h2 两腿共用）：br + 浏览器 UA，防盗链域带 Referer。
fn range_request(
    url: &str,
    a: u64,
    b: u64,
    referer: Option<&str>,
) -> Result<hyper::Request<BoxBody>, String> {
    let mut extra: Vec<(&'static str, hyper::header::HeaderValue)> = vec![
        ("accept", hyper::header::HeaderValue::from_static("*/*")),
        ("accept-encoding", hyper::header::HeaderValue::from_static("br")),
    ];
    if let Some(r) = referer {
        extra.push((
            "referer",
            hyper::header::HeaderValue::from_str(r)
                .map_err(|e| format!("referer 头构造失败: {e}"))?,
        ));
    }
    upstream::get_range(url, a, b, extra)
}

/// 段响应三道校验（h1/h2 两腿共用）：必须 206 分段交付；段定位与所求完全一致、
/// 总长与初片探明标称一致（防上游换版错位）；压缩方式与初片同锚（压缩一致才拼得拢）。
fn check_segment(
    parts: &http::response::Parts,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<&str>,
) -> Result<(), String> {
    if parts.status != StatusCode::PARTIAL_CONTENT {
        return Err(format!("上游 {}, 未按分段交付", parts.status.as_u16()));
    }
    let cr = parts
        .headers
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let want_prefix = format!("bytes {a}-{b}/");
    if !cr.starts_with(&want_prefix) {
        return Err(format!("段定位漂移: 期望 {want_prefix}…, 实得 {cr:?}"));
    }
    let got_total = cr
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("content-range 总长不可读: {cr:?}"))?;
    if got_total != total {
        return Err(format!("总长漂移: 初片 {total}, 本段 {got_total}"));
    }
    let enc = parts
        .headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if enc.as_deref() != anchor_enc {
        return Err(format!("压缩方式漂移: 初片 {anchor_enc:?}, 本段 {enc:?}"));
    }
    Ok(())
}

/// 单段拉取失败重试一次（h1 重试即重拨新连接），两败则整批放弃。
/// 校验：206 分段交付、段定位与总长不漂移（防上游换版错位）、压缩与初片同锚（压缩一致才拼得拢）。
async fn pull_range(
    leg: &Leg<'_>,
    url: &str,
    a: u64,
    b: u64,
    total: u64,
    anchor_enc: Option<&str>,
    referer: Option<&str>,
    log: &LogFn,
) -> Result<(u64, Vec<u8>), String> {
    let mut why = String::new();
    for attempt in 0..2 {
        if attempt > 0 {
            (log)(&format!("[分片] 段{a}-{b} 首拨失败({why}), 重试一次"));
        }
        let seg: Result<Vec<u8>, String> = async {
            let req = range_request(url, a, b, referer)?;
            let resp = tokio::time::timeout(
                std::time::Duration::from_secs(HEAD_STALL_SECS),
                leg.send(req, log),
            )
            .await
            .map_err(|_| format!("{HEAD_STALL_SECS}s 不发响应头, 判装死"))??;
            let (parts, body) = resp.into_parts();
            check_segment(&parts, a, b, total, anchor_enc)?;
            let data = collect_stall_bounded(body, std::time::Duration::from_secs(BODY_STALL_SECS))
                .await
                .map_err(|e| format!("段收体失败({e})"))?;
            if data.len() as u64 != b - a + 1 {
                return Err(format!("段长不符: 期望 {}, 实得 {}", b - a + 1, data.len()));
            }
            Ok(data.to_vec())
        }
        .await;
        match seg {
            Ok(data) => return Ok((a, data)),
            Err(e) => why = e,
        }
    }
    Err(format!("段{a}-{b} 两拨皆败: {why}"))
}

/// 校验并拼装：segments 可乱序；缺口/重叠/总长不符返回 Err。
fn assemble(mut segments: Vec<(u64, Vec<u8>)>, expected_total: u64) -> Result<Vec<u8>, String> {
    segments.sort_by_key(|(s, _)| *s);
    let mut pos = 0u64;
    let mut out = Vec::with_capacity(expected_total.min(u64::from(u32::MAX)) as usize);
    for (start, data) in segments {
        check_sequential(start, pos)?;
        pos += data.len() as u64;
        out.extend_from_slice(&data);
    }
    if pos != expected_total {
        return Err(format!("拼装总长 {pos} ≠ 标称 {expected_total}"));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/shard_fetch_tests.rs"]
mod shard_fetch_tests;

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/merge_tests.rs"]
mod assemble_tests;
