//! download 私有副本通道池：本次任务独占的 detach 通道，不进公共池、不受 20s 闲置焚毁。
//! 探测与起跑都从这里按源 host 取通道；跳转通道作废即通知 driver 关闭；任务结束整池销毁。
//! 与公共池的唯一区别：只活一次下载，没有复用、没有闲置计时，生命周期完全由本次任务掌握。

use crate::pool::ledger::H2Upstream;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Default)]
struct Inner {
    /// 每个源的可用通道（clone 句柄：一条 h2 连接可被同源多条流共享）。
    by_host: HashMap<String, Vec<H2Upstream>>,
    /// 所有登记过的通道（含已作废的），整池销毁时兜底关闭。
    all: Vec<H2Upstream>,
}

/// 副本池句柄：可 clone 传进异步任务，最后一个持有者 drop 时整池关闭。
#[derive(Clone)]
pub(crate) struct DialPool {
    inner: Arc<Mutex<Inner>>,
}

/// 任务级当前副本池：drive 侧按 host 现取通道用，避免给一整条调用链加参数。
/// 下载本来就是单任务（start 里有 running 互斥），全局指针安全。
static CURRENT: OnceLock<Mutex<Option<DialPool>>> = OnceLock::new();
fn current_slot() -> &'static Mutex<Option<DialPool>> {
    CURRENT.get_or_init(|| Mutex::new(None))
}

impl DialPool {
    /// 新建一个副本池并设为当前任务池（run 开头调用）。
    pub(crate) fn new() -> Self {
        let p = Self { inner: Arc::new(Mutex::new(Inner::default())) };
        *current_slot().lock().unwrap() = Some(p.clone());
        p
    }

    /// 取当前任务池的句柄（drive 侧用）。
    pub(crate) fn current() -> Option<DialPool> {
        current_slot().lock().unwrap().clone()
    }

    /// 清空当前任务池指针（run 收尾调用；句柄随各 Arc drop 关闭通道）。
    pub(crate) fn clear_current() {
        *current_slot().lock().unwrap() = None;
    }

    /// 登记一条 detach 通道到指定源。
    pub(crate) fn insert(&self, host: &str, up: H2Upstream) {
        let mut g = self.inner.lock().unwrap();
        g.all.push(up.clone());
        g.by_host.entry(host.to_string()).or_default().push(up);
    }

    /// 按源 host 取一条通道（clone 句柄）。
    pub(crate) fn take(&self, host: &str) -> Option<H2Upstream> {
        self.inner
            .lock()
            .unwrap()
            .by_host
            .get(host)
            .and_then(|v| v.first().cloned())
    }

    /// 作废某源的全部通道：跳转时旧通道连同爬坡一起作废，通知 driver 断开。
    /// detach 通道不在公共池，摘池是 no-op；本池移除即不再被 pump 取到。
    pub(crate) fn invalidate_host(&self, host: &str) {
        let gone: Vec<H2Upstream> = {
            let mut g = self.inner.lock().unwrap();
            g.by_host.remove(host).unwrap_or_default()
        };
        for up in gone {
            up.close.notify_one();
        }
    }

}

/// 关闭全部登记通道（幂等：Notify 多次通知无害）。
/// 必须挂在 Inner 上：DialPool 可 clone，若把 close 放在 DialPool::drop，
/// 每个任务句柄退出都会把整池连接一起掐断（实测首帧全灭）。Inner 只在最后一个
/// Arc 引用消失时析构，才是真正的「任务结束整池销毁」。
impl Drop for Inner {
    fn drop(&mut self) {
        for up in &self.all {
            up.close.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    /// 本地 duplex 造合法 h2 通道，无真网。
    async fn mk_up(ip: &str) -> H2Upstream {
        let (client_io, server_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = h2::server::handshake(server_io).await;
        });
        let (send, conn) = h2::client::handshake(client_io).await.expect("duplex 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        H2Upstream {
            ip: ip.to_string(),
            id: crate::pool::ledger::NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            hosts: vec![ip.to_string()],
            inflight: Arc::new(AtomicU32::new(0)),
            close: Arc::new(tokio::sync::Notify::new()),
            send,
        }
    }

    // 全局 CURRENT 是任务级单例，多个用例并行会互相 clear；合并成一个用例顺序执行，消除竞态。
    #[tokio::test]
    async fn dialpool_host_index_and_lifecycle() {
        // ① 按 host 隔离索引；未登记的源取不到；take 返回克隆句柄、池中仍在（同源多流共享一条连接）。
        let a = mk_up("1.1.1.1").await;
        let b = mk_up("2.2.2.2").await;
        let c = mk_up("3.3.3.3").await;
        let pool = DialPool::new();
        pool.insert("host-a", a.clone());
        pool.insert("host-b", b.clone());
        assert_eq!(pool.take("host-a").unwrap().id, a.id);
        assert_eq!(pool.take("host-b").unwrap().id, b.id);
        assert!(pool.take("host-c").is_none(), "没登记的源取不到通道");
        assert!(pool.take("host-a").is_some(), "take 返回克隆，池中仍在");

        // ② 作废指定源只摘它自己，不影响其他源（跳转作废的语义）。
        pool.invalidate_host("host-a");
        assert!(pool.take("host-a").is_none(), "作废的源不该再被取到");
        assert_eq!(pool.take("host-b").unwrap().id, b.id, "其他源不受影响");

        // ③ current 指向最新任务池（新任务替换指针，跨任务隔离）。
        let p2 = DialPool::new();
        p2.insert("host-b", c.clone());
        let cur = DialPool::current().expect("当前池存在");
        assert_eq!(cur.take("host-b").unwrap().id, c.id, "current 指向最新任务池");
        DialPool::clear_current();
        assert!(DialPool::current().is_none());
    }
}
