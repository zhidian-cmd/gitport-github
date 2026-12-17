//! 探路：各源并发发大 Range，遇跳转即机器人重拨重跑（直连镜像都管跳）；
//! 每通道取到首帧即掐断自己的试探流（不掐通道），首片即这一帧、多大记多大；
//! 只取大小不评快慢，连接留副本池供起步开流。

use super::dialpool::DialPool;
use super::first_win::{first_data_frame, total_of, FirstFrame};
use super::HEAD_BUDGET;
use crate::pool::ledger::H2Upstream;
use crate::server::upstream::{self};
use crate::util::LogFn;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 探测 Range 请求大小（与服务端肯推多少有关，与首片大小无关——首片=第一帧，多大记多大）。
pub const PROBE_LEN: u64 = 256 * 1024;
/// 首帧等待预算（单条流的兜底）。
const BODY_BUDGET: Duration = Duration::from_secs(30);
/// 跟跳上限，防环。
const MAX_HOPS: u8 = 6;

/// 探测产出：总大小、首包（写盘）、服务器给的文件名，以及每个输入通道跟跳后的最终态。
pub struct ProbeOut {
    pub total: u64,
    pub head: Vec<u8>,
    pub name: Option<String>,
    /// 与输入通道一一对应：Some((最终url, 最终dial_host, 最终通道, 首字节ms))；None = 该源探测失败出局。
    pub sources: Vec<Option<(String, String, H2Upstream, u64)>>,
}

/// 给一个来源拿通道（首包胜出路径仍走公共池；分段下载改走 dial_detached）。
pub async fn open_source(host: &str, log: &LogFn) -> Result<H2Upstream, String> {
    if crate::robot::route::dial_targets(host).is_some() {
        crate::pool::get_or_build(host, log).await.map(|(u, _)| u)
    } else {
        crate::pool::get_or_build_by_name(host, log).await
    }
}

/// 并发探测：每通道发同一个 256KB 试探片；遇 3xx 作废该通道、留 Location 让机器人重拨重跑；
/// 取到首帧即掐断该试探流（连接保留进副本池），首个吐出首帧的供总大小与首片。
pub async fn first_head(
    chans: Vec<(u32, H2Upstream, String)>,
    pool: &DialPool,
    log: &LogFn,
) -> Result<ProbeOut, String> {
    if chans.is_empty() {
        return Err("探路没有可用连接".to_string());
    }
    let n = chans.len();
    // (下标, 首字节ms, 总大小, 首片, 文件名, 最终url, 最终dial_host, 最终通道)
    let (tx, mut rx) = mpsc::channel::<(u32, u64, u64, Vec<u8>, Option<String>, String, String, H2Upstream)>(n);
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    for (idx, up, url) in chans {
        let tx = tx.clone();
        let log = log.clone();
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let mut cur_url = url;
            let mut cur_up = up;
            for _ in 0..MAX_HOPS {
                let req = match super::range_req(&cur_url, 0, PROBE_LEN) {
                    Ok(r) => r,
                    Err(e) => {
                        (log)(&format!("[探路] 通道 {idx} 请求构造失败: {e}"));
                        return;
                    }
                };
                let (resp, _ms) = match upstream::stream_on(&cur_up, &req, &None, HEAD_BUDGET).await {
                    Ok(r) => r,
                    Err(e) => {
                        (log)(&format!("[探路] 通道 {idx} 取响应头失败: {e}"));
                        return;
                    }
                };
                // 跳转：作废当前通道（连同尚未产生的爬坡），只留 Location 让机器人重拨后整片重跑。
                if resp.status().is_redirection() {
                    let Some(loc) = resp
                        .headers()
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                    else {
                        (log)(&format!("[探路] 通道 {idx} 跳转 {} 无 Location", resp.status()));
                        return;
                    };
                    let new_url = super::resolve_location(&cur_url, &loc);
                    let new_host = super::host_of(&new_url);
                    (log)(&format!("[探路] 通道 {idx} 跳转 → {new_host}, 重拨重跑试探"));
                    match super::dial_detached(&new_host, &log).await {
                        Ok(nup) => {
                            pool.insert(&new_host, nup.clone());
                            cur_up = nup;
                            cur_url = new_url;
                            continue;
                        }
                        Err(e) => {
                            (log)(&format!("[探路] 通道 {idx} 重拨 {new_host} 失败: {e}"));
                            return;
                        }
                    }
                }
                if !resp.status().is_success() {
                    (log)(&format!("[探路] 通道 {idx} 非成功状态 {}", resp.status()));
                    return;
                }
                let total = total_of(&resp);
                if total == 0 {
                    (log)(&format!(
                        "[探路] 通道 {idx} 总长为 0（缺 Content-Range/Content-Length）"
                    ));
                    return;
                }
                let name = super::disposition_name(resp.headers());
                let ctype = resp
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                // 只等首帧：拿到即掐断试探流（body drop），连接不掐、留给起步开流。
                let (stop, _body) =
                    first_data_frame(resp.into_body(), Instant::now() + BODY_BUDGET).await;
                let d = match stop {
                    FirstFrame::Got(d) => d,
                    other => {
                        let why = match other {
                            FirstFrame::FrameErr(e) => format!("帧错误 {e}"),
                            FirstFrame::Ended => "流提前结束".to_string(),
                            FirstFrame::Timeout => "首帧超时".to_string(),
                            FirstFrame::Got(_) => unreachable!(),
                        };
                        (log)(&format!("[探路] 通道 {idx} 没拿到数据帧: {why}"));
                        return;
                    }
                };
                let ttfb = t0.elapsed().as_millis() as u64;
                let head = d.to_vec();
                let dial_host = super::host_of(&cur_url);
                (log)(&format!(
                    "[探路] 通道 {idx} 探得 total={total} ctype={ctype} 首片={}B host={dial_host}",
                    head.len()
                ));
                let _ = tx
                    .send((idx, ttfb, total, head, name, cur_url, dial_host, cur_up))
                    .await;
                return;
            }
        }));
    }
    drop(tx);

    // 等所有通道给出终态（各自取到首帧就掐流，不会为等满试探片拖时间）。
    // 慢镜像服务端跟跳后才吐首帧，必须等它——提前发车等于把镜像全踢出局。
    let mut rows: Vec<(u32, u64, u64, Vec<u8>, Option<String>, String, String, H2Upstream)> =
        Vec::new();
    while let Some(r) = rx.recv().await {
        rows.push(r);
    }
    // 首个吐出首帧的供总大小与首片；按首字节时间取最快者。
    rows.sort_by_key(|r| r.1);
    let Some(first) = rows.first() else {
        for h in &handles {
            h.abort();
        }
        return Err("所有来源都没拿到首帧".to_string());
    };
    let total = first.2;
    let head = first.3.clone();
    let name = first.4.clone();
    (log)(&format!(
        "[探路] 首响应源 {} (首字节 {}ms, 首片 {}B, 总 {total}B)",
        first.0,
        first.1,
        head.len()
    ));
    for h in &handles {
        h.abort();
    }

    // 按输入下标还原每通道最终态；探测失败的通道留 None，由 run 出局。
    let mut sources: Vec<Option<(String, String, H2Upstream, u64)>> = vec![None; n];
    for (idx, ttfb, _, _, _, url, host, up) in rows {
        if (idx as usize) < n {
            sources[idx as usize] = Some((url, host, up, ttfb));
        }
    }
    Ok(ProbeOut { total, head, name, sources })
}
