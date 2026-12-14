//! 管：常驻机器人。循环等两件事——取投来的命中留痕、定时到点清扫。
//! 过期判定收在这里：新鲜摸 mtime（最近被取）；过期叫存续期——带凭证问一句
//! （304 只续保鲜期 / 200 覆盖 / 问不出结果回退整包重拉），同 URL 在途合并去重。

use super::store;
use super::Mail;
use crate::util::LogFn;

/// 清扫周期：10 分钟一轮，替代原先写在入库路径上的顺手清扫。
const SWEEP_INTERVAL_SECS: u64 = 600;

/// 起常驻任务（显式传 runtime：启动点在 main 里、runtime 上下文建立之前）；
/// 邮箱随缓存实例存活，实例没了循环自然退出。
pub(in crate::server::mitm) fn start(
    rt: &tokio::runtime::Runtime,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<Mail>,
    log: LogFn,
) {
    rt.spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(SWEEP_INTERVAL_SECS));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                mail = rx.recv() => {
                    let Some(mail) = mail else {
                        return; // 邮箱关闭 = 缓存实例消亡
                    };
                    handle(mail, &log);
                }
                _ = tick.tick() => sweep_all(&log),
            }
        }
    });
}

/// 处理一条命中留痕。过期处理分两种：资源带凭证问一句续期（304 续保鲜期 / 200
/// 覆盖 / 问不出结果回退整包重拉）；首页直接删（后台没有登录态，问出来的结果
/// 不对版，存下去发给登录用户就错了——随请求行不能后台拉）。
fn handle(mail: Mail, log: &LogFn) {
    match mail {
        Mail::Resource {
            url,
            host,
            stored_at_ms,
            etag,
            last_modified,
        } => {
            let now = crate::util::now_ms();
            if !store::is_expired(&host, stored_at_ms, now) {
                store::touch(&url, &host); // 新鲜：摸 mtime 表示最近被取过
                return;
            }
            (log)(&format!("[库存] {url} 已过保鲜期, 后台续期"));
            store::revalidate(&url, &host, etag, last_modified, log);
        }
        Mail::Home { url, stored_at_ms } => {
            let now = crate::util::now_ms();
            if !store::is_expired("github.com", stored_at_ms, now) {
                store::touch(&url, "github.com"); // 新鲜：摸 mtime
                return;
            }
            store::remove(&url, "github.com");
            (log)("[缓存] 首页快照过期, 删除条目, 下次访问随请求存新");
        }
    }
}

/// 定时清扫：资产超量淘汰；图片超"保鲜期 + 7 天宽限"删；keep 超 7 天 mtime 删。
fn sweep_all(log: &LogFn) {
    store::sweep_assets();
    store::sweep_images();
    store::sweep_keep();
    (log)("[缓存] 定时清扫一轮完成");
}

#[cfg(test)]
#[path = "../../../tests/server/mitm/cache/manage.rs"]
mod manage_tests;
