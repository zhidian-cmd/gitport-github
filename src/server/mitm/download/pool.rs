//! 通道池（阶段①）：唯一通道供给方 + <4MB 自闭环。
//! 首连接即探针：206 拉 [0,10KB) 作首段，body 不丢弃；小文件直接转 200，中等文件同通道多 stream
//! 分片，经 MergeBody 按字节序交付。≥4MB / 探测异常 / 任一段失败 → 回原链路，不进派发器、不产面板。
//! builder/detector/timer/dispatcher/cutter 属阶段②，当前不在这里。
use super::plan::{segments_for, ECT_THRESHOLD};
use super::{
    direct_split::{self, Tpl},
    merge::{self, MergeBody},
    mirror::{self, Fetch, FilledSeg, SplitCtx},
};
use super::super::{path_of, UpstreamInfo};
use crate::server::{
    protocol::{self, BoxBody},
    upstream,
};
use crate::util::LogFn;
use crate::pool;
use bytes::Bytes;
use futures_util::future::join_all;
use http::{HeaderMap, StatusCode};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

/// 探针长度（与 direct_split 一致）：既是探大小的请求，也是交付首段前缀。
const PROBE_BYTES: u64 = 10 * 1024;
/// 段响应头预算：防上游装死。
const SEG_HEAD_BUDGET: Duration = Duration::from_secs(8);
/// 段级重试次数（同通道重拉整段，头未发出前不交半截）。
const SEG_ATTEMPTS: u8 = 3;
/// 单家镜像最多建几条通道。
const MIRROR_CAP: usize = 5;
/// 面板缓存有效期：命中直接复用通道连接，读数仍每次实时读 mirror_load。
const PANEL_TTL: Duration = Duration::from_secs(5);
/// 按 chain_host 缓存已建面板 + 建好时刻；TTL 到期或面板空则重建。
static PANEL_CACHE: LazyLock<Mutex<HashMap<String, (ChannelPanel, Instant)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 面板里的通道：镜像和直连都带 h2 句柄；key 是 MirrorLoad 记账键（ECT 读它）。
#[derive(Clone)]
pub(super) enum ChannelKind {
    Mirror { base: String, up: upstream::H2Upstream },
    Direct(upstream::H2Upstream),
}

#[derive(Clone)]
pub(super) struct Channel {
    pub(super) key: String,
    pub(super) kind: ChannelKind,
}

/// 就绪面板：建齐后交给派发器；派发器不建通道，只从这里要。
#[derive(Clone)]
pub(super) struct ChannelPanel {
    pub(super) channels: Vec<Channel>,
}

/// 建齐面板（镜像按 settings 注册表链 + 直连池）：唯一通道供给口。
/// 命中 TTL 内缓存直接复用通道连接；读数不缓存，仍由派发器实时读 mirror_load。
/// 镜像建连失败跳过，不交半就绪面板。
pub(super) async fn ensure_channels(host: &str, chain_host: &str, log: &LogFn) -> ChannelPanel {
    if let Some((panel, at)) = PANEL_CACHE.lock().unwrap().get(chain_host) {
        if at.elapsed() < PANEL_TTL && !panel.channels.is_empty() {
            return panel.clone();
        }
    }
    let mut channels = Vec::new();
    let connects = futures_util::future::join_all(
        pool::mirror_chain(chain_host)
            .into_iter()
            .take(MIRROR_CAP)
            .map(|mirror| async move {
                let result = super::builder::connect(&mirror, log).await;
                (mirror, result)
            }),
    )
    .await;
    for (mirror, result) in connects {
        match result {
            Ok(up) => channels.push(Channel {
                key: mirror.clone(),
                kind: ChannelKind::Mirror { base: mirror, up },
            }),
            Err(e) => (log)(&format!("[下载池] 镜像 {mirror} 建连跳过({e})")),
        }
    }
    // 直连只要一条：h2 多流复用，不按 host 分档、不多 IP 补建。
    let key = mirror::direct_load_key(chain_host);
    for up in pool::gather_channels(host, 1, log).await {
        channels.push(Channel {
            key: key.clone(),
            kind: ChannelKind::Direct(up),
        });
    }
    let panel = ChannelPanel { channels };
    if !panel.channels.is_empty() {
        PANEL_CACHE
            .lock()
            .unwrap()
            .insert(chain_host.to_string(), (panel.clone(), Instant::now()));
    }
    panel
}

/// 探大小结果：总长 + 是否够格进切片。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// 拿到总长，交分档决策。
    Total(u64),
    /// 上游不回长度（chunked/无 Content-Range）→ 交回单流。
    Unknown,
}

/// 从探片响应头解析总长：优先 Content-Range 的 `/total`，退回 Content-Length。
pub(crate) fn parse_total(content_range: Option<&str>, content_length: Option<&str>) -> Probe {
    if let Some(total) = merge::content_range_total(content_range) {
        return Probe::Total(total);
    }
    match content_length.and_then(|v| v.parse::<u64>().ok()) {
        Some(n) if n > 0 => Probe::Total(n),
        _ => Probe::Unknown,
    }
}

/// <4MB 的切片决策：按分档把 [0,total) 切成零缝区间；≥4MB 交派发器（返回空表示不在本池闭环）。
pub(crate) fn plan_small(total: u64) -> Vec<(u64, u64)> {
    if total >= ECT_THRESHOLD {
        return Vec::new(); // ≥4MB：交派发器
    }
    let n = segments_for(total);
    if n <= 1 {
        return Vec::new(); // ≤128K 单流，不分片
    }
    merge::split_even(0, total, n)
}

/// 切片是否落在池内闭环（<4MB 且非单流）。派发器与单流都不在这里。
pub(crate) fn is_pool_closed(total: u64) -> bool {
    total < ECT_THRESHOLD && segments_for(total) > 1
}

/// 单字节探片（bytes=a-a）：外部下载器探总长。找直连通道池要一条通道，
/// 原请求原样发、原样回；不探区间大小、不切片、不建面板、不进派发器。
/// 拿通道失败或起流失败 → None 交回原链路，不把半截响应交出去。
pub(super) async fn probe_direct(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
) -> Option<hyper::Response<BoxBody>> {
    let path = path_of(out.uri());
    let up = crate::pool::gather_channels(host, 1, log)
        .await
        .into_iter()
        .next()?;
    match upstream::stream_on(&up, out, &None::<Bytes>, SEG_HEAD_BUDGET).await {
        Ok((resp, _ms)) => Some(resp),
        Err(e) => {
            (log)(&format!(
                "[下载池] {host}{path} 单字节探片直发失败({e}), 回原链路"
            ));
            None
        }
    }
}

/// 阶段①真实入口：池内闭环拉 <4MB 文件；返回 None 交回原链路。
///
/// 流程：借池子取一条直连 h2 → `[0,10KB)` 探针 → 总长判定 → 小文件直接交付 /
/// 中等文件剩余段同通道并发 → MergeBody 按字节序交付。所有失败都在头发出前回退。
pub(super) async fn acquire_small(
    log: &LogFn,
    out: &hyper::Request<BoxBody>,
    host: &str,
    info: &UpstreamInfo,
) -> Result<Option<hyper::Response<BoxBody>>, String> {
    let path = path_of(out.uri());
    let Some(up) = crate::pool::gather_channels(host, 1, log).await.into_iter().next() else {
        return Ok(None); // 池冷且建连失败：交原链路兜底
    };
    *info.lock().unwrap() = up.ip.clone();

    let tpl = Tpl::of(out);
    let probe_req = tpl.build(0, PROBE_BYTES)?;
    let probe = tokio::time::timeout(
        SEG_HEAD_BUDGET,
        upstream::h2_send(&up, &probe_req, &None::<Bytes>),
    )
    .await
    .map_err(|_| "探片响应头超时".to_string())??;
    if probe.status() != StatusCode::PARTIAL_CONTENT {
        drop(probe.into_body()); // 上游忽略 Range：不记死，交原链路
        return Ok(None);
    }

    let cr = probe
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok());
    let total = match parse_total(
        cr,
        probe
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
    ) {
        Probe::Total(t) if t > 0 => t,
        _ => {
            drop(probe.into_body());
            return Ok(None);
        }
    };
    // ≥4MB 属阶段②派发器；10KB~128K 按档是单流，不在池内切片。两者都回原链路，
    // 这里不建镜像通道、不切 32 片、不碰面板。
    if total > PROBE_BYTES && !is_pool_closed(total) {
        drop(probe.into_body());
        return Ok(None);
    }

    // 探针区间必须精确覆盖开头：起点 0；小文件短探针覆盖到 total-1，常规探针到 10KB-1。
    let want_end = total.min(PROBE_BYTES) - 1;
    if merge::content_range_start(cr) != Some(0) || merge::content_range_end(cr) != Some(want_end)
    {
        drop(probe.into_body());
        return Ok(None);
    }

    let probe_hs = probe.headers().clone();
    let prefix = tokio::time::timeout(SEG_HEAD_BUDGET, http_body_util::BodyExt::collect(probe.into_body()))
        .await
        .map_err(|_| "探片体收集超时".to_string())?
        .map_err(|e| format!("探片体读取失败: {e}"))?
        .to_bytes();
    if prefix.len() as u64 != want_end + 1 {
        (log)(&format!(
            "[下载池] {host}{path} 探针体不足({}B/{}B), 回原链路",
            prefix.len(),
            want_end + 1
        ));
        return Ok(None);
    }

    // 小文件：探针一次拿全，body 不丢弃，直接转 200 交付（不多一次往返）。
    if total <= PROBE_BYTES {
        (log)(&format!(
            "[下载池] {host}{path} {total}B 探针即全量, 池内单流交付"
        ));
        return Ok(into_200(&probe_hs, total, protocol::full_body(prefix)));
    }

    // 中等文件：首段是探针的 [0,10KB)，剩余按分档切成 n-1 段，同通道并发拉。
    let n = plan_small(total).len().max(2);
    let segs = merge::split_even(PROBE_BYTES, total - PROBE_BYTES, n - 1);
    let futs = segs.iter().map(|&(s, e)| {
        let up = up.clone();
        let tpl = tpl.clone();
        let log = log.clone();
        async move {
            let mut last = String::new();
            for _ in 0..SEG_ATTEMPTS {
                let res = tokio::time::timeout(
                    SEG_HEAD_BUDGET,
                    direct_split::fetch_segment(&up, &tpl, s, e, &log),
                )
                .await;
                match res {
                    Ok(Ok(v)) => return Ok(v),
                    Ok(Err(err)) => last = err,
                    Err(_) => last = "段响应头超时".to_string(),
                }
            }
            Err(last)
        }
    });
    let results = join_all(futs).await;
    if let Some((i, why)) = results
        .iter()
        .enumerate()
        .find_map(|(i, r)| r.as_ref().err().map(|e| (i, e)))
    {
        (log)(&format!(
            "[下载池] {host}{path} 第 {} 段失败({why}), 回原链路",
            i + 1
        ));
        return Ok(None); // 头未发出，重头走旧链路安全
    }

    let owner = format!("pool/{host}");
    let mut entries: Vec<(u64, u64, std::time::Instant, BoxBody, String, u64)> =
        Vec::with_capacity(segs.len() + 1);
    entries.push((
        0,
        PROBE_BYTES,
        std::time::Instant::now(),
        protocol::full_body(prefix),
        owner.clone(),
        0,
    ));
    for (i, r) in results.into_iter().enumerate() {
        let Ok((body, _hs)) = r else {
            return Ok(None);
        };
        entries.push((
            segs[i].0,
            segs[i].1,
            std::time::Instant::now(),
            body,
            owner.clone(),
            0,
        ));
    }

    // 缺口补发仍骑直连：补发器由驱动循环按需叫起，不建面板、不经派发器。
    let fetch: Fetch = {
        let tpl = Arc::new(tpl);
        let host = host.to_string();
        let log = log.clone();
        Arc::new(move |from: u64, to: u64| {
            let tpl = tpl.clone();
            let host = host.clone();
            let log = log.clone();
            Box::pin(async move {
                let (up, _) = crate::pool::get_or_build(&host, &log).await?;
                let (body, _) = direct_split::fetch_segment(&up, &tpl, from, to, &log).await?;
                Ok(FilledSeg {
                    body,
                    owner: format!("pool/{host}"),
                    ramp: 0,
                })
            })
        })
    };
    let body = mirror::drive_split(
        MergeBody::new(entries, total).without_yield().with_log(log.clone()),
        SplitCtx {
            fetch,
            host: host.to_string(),
            log: log.clone(),
        },
    );
    (log)(&format!(
        "[下载池] {host}{path} {total}B 切 {} 片, 池内直连并发交付",
        segs.len() + 1
    ));
    Ok(into_200(&probe_hs, total, body))
}

/// 探针 206 头 → 交付 200 头：剥 Range/逐跳头，按总长重写 Content-Length。
fn into_200(
    headers: &HeaderMap,
    total: u64,
    body: BoxBody,
) -> Option<hyper::Response<BoxBody>> {
    let builder = direct_split::copy_response_headers(
        hyper::Response::builder().status(StatusCode::OK),
        headers,
    );
    builder
        .header(http::header::CONTENT_LENGTH, total)
        .header(http::header::ACCEPT_RANGES, "bytes")
        .body(body)
        .ok()
}
