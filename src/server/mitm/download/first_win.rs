//! 首包胜出下载（codeload 专用）：这类压缩包不认 Range，一刀切成多段会全军覆没。
//! 改为多源同时发普通 GET，谁先吐出第一帧就骑谁，其余当场掐断；
//! 赢家那一条流从首帧一路写到尾，不切段、不拼接。

use super::HEAD_BUDGET;
use crate::pool::ledger::H2Upstream;
use crate::server::protocol::BoxBody;
use crate::server::upstream::{self, BROWSER_UA};
use crate::util::LogFn;
use bytes::Bytes;
use futures_util::future::join_all;
use http_body_util::BodyExt;
use std::io::Write as _;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 首帧等待预算：拖过这个时间的源直接出局，不等它。
const FIRST_FRAME_BUDGET: Duration = Duration::from_secs(12);
/// 赢家半路断，整条重来几次。
const MAX_ATTEMPTS: u32 = 2;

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
            let req = match hyper::Request::builder()
                .method(http::Method::GET)
                .uri(&url)
                .header(http::header::USER_AGENT, BROWSER_UA)
                .header(http::header::RANGE, format!("bytes=0-{RANGE_END}"))
                .body(crate::server::protocol::empty_body())
            {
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
            let mut body = resp.into_body();
            let deadline = Instant::now() + FIRST_FRAME_BUDGET;
            loop {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    break;
                }
                match tokio::time::timeout(remain, body.frame()).await {
                    Ok(Some(Ok(frame))) => {
                        if let Some(d) = frame.data_ref() {
                            if !d.is_empty() {
                                let ttfb_ms = t0.elapsed().as_millis() as u64;
                                let _ = tx
                                    .send(First {
                                        src,
                                        total,
                                        name,
                                        ttfb_ms,
                                        head: d.clone(),
                                        body,
                                    })
                                    .await;
                                return;
                            }
                        }
                    }
                    Ok(Some(Err(e))) => {
                        (log)(&format!("[首包胜出] 源{src} 收体失败: {e}"));
                        break;
                    }
                    Ok(None) => {
                        (log)(&format!("[首包胜出] 源{src} 体提前结束"));
                        break;
                    }
                    Err(_) => {
                        (log)(&format!("[首包胜出] 源{src} 首帧超时"));
                        break;
                    }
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

    // 源清单：带 token 的私有包只走直连，token 不给镜像。
    let token = has_token(url);
    let mut sources: Vec<(String, String)> = if token {
        Vec::new()
    } else {
        crate::settings::worker_mirrors()
            .into_iter()
            .filter(|w| w.on && !w.invalid)
            .map(|w| {
                (
                    super::host_of(&w.url),
                    super::mirror_url(&w.url, &w.template, url),
                )
            })
            .collect()
    };
    let direct_url = super::resolve_final(url, log).await;
    sources.push(("直连".to_string(), direct_url));
    if token {
        (log)("[首包胜出] 链接带 token, 只走直连");
    }

    // 每源取一条池连接：有的话直接复用，没有才拨。
    let connects = join_all(sources.iter().map(|(label, murl)| {
        let dial_host = super::host_of(murl);
        let log = log.clone();
        async move {
            let up = super::probe::open_source(&dial_host, &log).await;
            (label.clone(), murl.clone(), up)
        }
    }))
    .await;
    let mut built: Vec<(String, String, H2Upstream)> = Vec::new();
    for (label, murl, up) in connects {
        match up {
            Ok(up) => built.push((label, murl, up)),
            Err(e) => (log)(&format!("[首包胜出] {label} 建连失败: {e}")),
        }
    }
    if built.is_empty() {
        return Err("没有来源建连成功".to_string());
    }

    for attempt in 1..=MAX_ATTEMPTS {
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
        // 速度用 250ms 滑动窗口：这段时间收到的字节 ÷ 实际经过时间，
        // 不再是"全程累计÷总时长"（那段被开头等待拉低，显示总是偏小）。
        const SPEED_WINDOW: Duration = Duration::from_millis(250);
        let mut done = winner.head.len() as u64;
        let mut win_bytes = done;
        let mut win_at = Instant::now();
        let mut last_speed = 0u64;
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
                        let now = Instant::now();
                        let elapsed = now.duration_since(win_at);
                        let speed = if elapsed >= SPEED_WINDOW {
                            let v = (done - win_bytes) as f64 / elapsed.as_secs_f64();
                            win_bytes = done;
                            win_at = now;
                            last_speed = v as u64;
                            last_speed
                        } else {
                            // 窗口没到，沿用上一个窗口的速度，别把数字刷成 0。
                            last_speed
                        };
                        super::set_status(|s| {
                            s.done = done;
                            s.speed = speed;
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
        // 收尾时最后不足一个窗口的字节也补上，速度停在真实值而非上上拍。
        let tail = Instant::now().duration_since(win_at);
        if tail >= Duration::from_millis(50) && done > win_bytes {
            last_speed = ((done - win_bytes) as f64 / tail.as_secs_f64()) as u64;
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
            s.speed = last_speed;
        });
        return Ok(());
    }
    Err(format!("首包胜出下载失败（{MAX_ATTEMPTS} 次）"))
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/first_win.rs"]
mod tests;
