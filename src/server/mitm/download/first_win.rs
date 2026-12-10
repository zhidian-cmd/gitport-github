//! 首包胜出下载（codeload 专用）：这类压缩包不认 Range，一刀切成多段会全军覆没。
//! 改为多源同时发普通 GET，谁先吐出第一帧就骑谁，其余当场掐断；
//! 赢家那一条流从首帧一路写到尾，不切段、不拼接。

use super::HEAD_BUDGET;
use crate::pool::ledger::H2Upstream;
use crate::server::upstream::BoxBody;
use crate::server::upstream;
use crate::util::LogFn;
use bytes::Bytes;
use http_body_util::BodyExt;
use std::io::Write as _;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 首帧等待预算：拖过这个时间的源直接出局，不等它。
const FIRST_FRAME_BUDGET: Duration = Duration::from_secs(12);
/// 赢家半路断，整条重来几次。
const MAX_ATTEMPTS: u32 = 2;

/// 限时等首帧的结果：Got = 首个非空数据帧；其余三种收手原因由调用方各自处置。
pub(crate) enum FirstFrame {
    Got(Bytes),
    FrameErr(std::io::Error),
    Ended,
    Timeout,
}

/// 限时等首个非空数据帧（探路与首包胜出共用的内核）：空帧（h2 头帧）跳过，
/// 错误/流尽/超时即收手。body 所有权进出——首包胜出要把体移交给赢家，原样奉还。
pub(crate) async fn first_data_frame(body: BoxBody, deadline: Instant) -> (FirstFrame, BoxBody) {
    let mut body = body;
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            return (FirstFrame::Timeout, body);
        }
        match tokio::time::timeout(remain, body.frame()).await {
            Ok(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    if !d.is_empty() {
                        return (FirstFrame::Got(d.clone()), body);
                    }
                }
            }
            Ok(Some(Err(e))) => return (FirstFrame::FrameErr(e), body),
            Ok(None) => return (FirstFrame::Ended, body),
            Err(_) => return (FirstFrame::Timeout, body),
        }
    }
}

/// 抢赢的源：数据 + 总长 + 服务器给的文件名 + 首帧 + 余下的体。
struct First {
    src: usize,
    total: u64,
    name: Option<String>,
    ttfb_ms: u64,
    head: Bytes,
    body: BoxBody,
}

/// 私有仓库的 codeload 链接把 token 写在查询串里，这种只许走直连。
fn has_token(url: &str) -> bool {
    let Some((_, query)) = url.split_once('?') else {
        return false;
    };
    query.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
        key.contains("token") || key.contains("sig") || key.contains("expires")
    })
}

/// 请求带一个超大固定 Range（end 远超任何文件大小）：各家要么回 200+Content-Length、
/// 要么回 206+Content-Range，响应头都带总长，体照常给整文件。一个请求同时拿总长和体。
const RANGE_END: u64 = 1_000_000_000;

/// 从响应头读总长：206 看 Content-Range 的 `/总长`，200 看 Content-Length；都没有返回 0。
fn total_of<B>(resp: &hyper::Response<B>) -> u64 {
    if let Some(cr) = resp
        .headers()
        .get(http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(total) = cr.rsplit('/').next().and_then(|s| s.parse::<u64>().ok()) {
            return total;
        }
    }
    resp.headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// 非 2xx、或拿 HTML 挑战页糊弄的源不算数（公共镜像常见）。
fn usable<B>(resp: &hyper::Response<B>) -> bool {
    if !resp.status().is_success() {
        return false;
    }
    !resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.to_ascii_lowercase().contains("text/html"))
}

/// 并发抢首帧：赢家带走整条流，输家当场掐断。
async fn race(chans: Vec<(usize, H2Upstream, String)>, log: &LogFn) -> Result<First, String> {
    if chans.is_empty() {
        return Err("没有来源可抢".to_string());
    }
    let (tx, mut rx) = mpsc::channel::<First>(chans.len());
    let mut handles = Vec::new();
    for (src, up, url) in chans {
        let tx = tx.clone();
        let log = log.clone();
        handles.push(tokio::spawn(async move {
            let req = match super::range_req(&url, 0, RANGE_END + 1) {
                Ok(r) => r,
                Err(e) => {
                    (log)(&format!("[首包胜出] 源{src} 请求构造失败: {e}"));
                    return;
                }
            };
            let t0 = Instant::now();
            let resp = match upstream::stream_on(&up, &req, &None, HEAD_BUDGET).await {
                Ok((r, _)) => r,
                Err(e) => {
                    (log)(&format!("[首包胜出] 源{src} 请求失败: {e}"));
                    return;
                }
            };
            if !usable(&resp) {
                (log)(&format!("[首包胜出] 源{src} 非文件响应 {}", resp.status()));
                return;
            }
            let total = total_of(&resp);
            let name = super::disposition_name(resp.headers());
            let deadline = Instant::now() + FIRST_FRAME_BUDGET;
            let (stop, body) = first_data_frame(resp.into_body(), deadline).await;
            match stop {
                FirstFrame::Got(head) => {
                    let ttfb_ms = t0.elapsed().as_millis() as u64;
                    let _ = tx.send(First { src, total, name, ttfb_ms, head, body }).await;
                }
                FirstFrame::FrameErr(e) => {
                    (log)(&format!("[首包胜出] 源{src} 收体失败: {e}"));
                }
                FirstFrame::Ended => {
                    (log)(&format!("[首包胜出] 源{src} 体提前结束"));
                }
                FirstFrame::Timeout => {
                    (log)(&format!("[首包胜出] 源{src} 首帧超时"));
                }
            }
        }));
    }
    drop(tx);
    let winner = rx.recv().await.ok_or("所有来源都没吐出首帧".to_string())?;
    for h in handles {
        h.abort();
    }
    Ok(winner)
}

/// 首包胜出整条下载：赢家从首帧写到尾；半路断就整条重来一次。
pub(crate) async fn run(url: &str, path: &str, log: &LogFn) -> Result<(), String> {
    super::TOTAL_DONE.store(0, Ordering::Relaxed);
    // 独立速度采样：每 100ms 读一次总落盘字节，差值 ÷ 实际经过时间。
    // 字节不涨速度就归零，不再被一大帧撑出的旧值顶在半空。
    let _sampler = super::spawn_speed_sampler(|speed, _| super::set_status(|s| s.speed = speed));

    // 源清单 + 探路：带 token 的私有包只走直连（不给镜像），其余走公共入口。
    let token = has_token(url);
    let connects = super::collect_sources(url, !token, false, log).await;
    let mut built: Vec<(String, String, H2Upstream)> = Vec::new();
    for (label, murl, _dial, up) in connects {
        match up {
            Ok(up) => built.push((label, murl, up)),
            Err(e) => (log)(&format!("[首包胜出] {label} 建连失败: {e}")),
        }
    }
    if token {
        (log)("[首包胜出] 链接带 token, 只走直连");
    }
    if built.is_empty() {
        return Err("没有来源建连成功".to_string());
    }

    for attempt in 1..=MAX_ATTEMPTS {
        if super::cancelled() {
            super::set_status(|s| {
                s.running = false;
                s.stage = "已取消".to_string();
            });
            return Ok(());
        }
        let chans = built
            .iter()
            .enumerate()
            .map(|(i, (_, murl, up))| (i, up.clone(), murl.clone()))
            .collect();
        let mut winner = match race(chans, log).await {
            Ok(w) => w,
            Err(e) => {
                (log)(&format!("[首包胜出] 第 {attempt} 次抢首帧失败: {e}"));
                continue;
            }
        };
        (log)(&format!(
            "[首包胜出] 赢家 {} 首字节 {}ms, 首片 {}B, 总 {}B",
            built[winner.src].0, winner.ttfb_ms, winner.head.len(), winner.total
        ));

        // 文件名优先用服务器给的（codeload 的 URL 末段是分支名 main，不是文件名）。
        let full = match &winner.name {
            Some(n) => super::target_path_named(path, n)?,
            None => super::target_path(path, url)?,
        };
        let name = full.file_name().unwrap_or_default().to_string_lossy();
        let tmp = full.with_file_name(format!(".{name}.gitport-part"));
        let mut file = match std::fs::File::create(&tmp) {
            Ok(f) => f,
            Err(e) => {
                (log)(&format!("[首包胜出] 第 {attempt} 次建档失败: {e}"));
                continue;
            }
        };
        if let Err(e) = file.write_all(&winner.head) {
            (log)(&format!("[首包胜出] 第 {attempt} 次写首片失败: {e}"));
            continue;
        }
        let mut done = winner.head.len() as u64;
        super::TOTAL_DONE.store(done, Ordering::Relaxed);
        super::set_status(|s| {
            s.stage = "下载中".to_string();
            s.total = winner.total;
            s.done = done;
            if winner.total > 0 {
                s.percent = done as f64 / winner.total as f64 * 100.0;
            }
        });

        let mut failed = false;
        loop {
            // 逐帧查取消：命中即删半成品临时文件、状态置已取消。
            if super::cancelled() {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                super::set_status(|s| {
                    s.running = false;
                    s.stage = "已取消".to_string();
                });
                return Ok(());
            }
            match winner.body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(d) = frame.data_ref() {
                        if d.is_empty() {
                            continue;
                        }
                        if let Err(e) = file.write_all(d) {
                            (log)(&format!("[首包胜出] 第 {attempt} 次写盘失败: {e}"));
                            failed = true;
                            break;
                        }
                        done += d.len() as u64;
                        super::TOTAL_DONE.store(done, Ordering::Relaxed);
                        super::set_status(|s| {
                            s.done = done;
                            if winner.total > 0 {
                                s.percent = done as f64 / winner.total as f64 * 100.0;
                            }
                        });
                    }
                }
                Some(Err(e)) => {
                    (log)(&format!("[首包胜出] 第 {attempt} 次赢家流中断: {e}"));
                    failed = true;
                    break;
                }
                None => break,
            }
        }
        drop(file);
        if failed {
            let _ = std::fs::remove_file(&tmp);
            continue;
        }
        if let Err(e) = std::fs::rename(&tmp, &full) {
            let _ = std::fs::remove_file(&tmp);
            (log)(&format!("[首包胜出] 第 {attempt} 次改名失败: {e}"));
            continue;
        }
        (log)(&format!("[下载器] 完成: {} ({done}B)", full.display()));
        super::set_status(|s| {
            s.running = false;
            s.stage = "完成".to_string();
            s.done = done;
            s.percent = 100.0;
            s.speed = 0;
        });
        return Ok(());
    }
    Err(format!("首包胜出下载失败（{MAX_ATTEMPTS} 次）"))
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/first_win.rs"]
mod tests;
