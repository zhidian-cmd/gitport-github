//! 建连机器人测试：无候选 IP 的申请语义。
use crate::util::LogFn;
use std::sync::Arc;

fn quiet_log() -> LogFn {
    Arc::new(|_| {})
}

/// 无候选 IP（host 不在路由表）→ 不拨号不碰网，快速失败。
#[tokio::test]
async fn h1_build_without_candidates_returns_empty() {
    crate::pool::builder::build_h1_legs("definitely.not.routed.invalid", 2, &quiet_log()).await;
    assert_eq!(
        crate::server::upstream::h1_count_on_ip("definitely.not.routed.invalid"),
        0,
        "无候选不得虚报通道"
    );
}
