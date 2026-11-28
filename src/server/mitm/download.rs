//! download：下载系统门面——四机器人串成一条流水线，对外只暴露 `enter` 一个接口。
//!
//! 分层：gate 门（四类白名单 + 带不带 Range 分岔）→ pool 通道池（唯一通道供给，
//! 数据字典 + <4MB 闭环）→ dispatcher 派发器（ECT 竞速，n/m 调度）→ cutter 切尾
//! （最佳切尾 + 停包看门狗）→ merge 合并交付。crew 镜像机器人在最上游拨号供池。
//!
//! 旧链路（普通流量的镜像 chain_fetch）也住在本系统 crew.rs，平铺重导出给 mitm/mod.rs，
//! 签名不变；`download::mirror::` 这条二级路径已消失。

mod crew;
mod cutter;
/// 段请求模板与直连段拉取：只服务 download 内部。
mod direct;
mod dispatcher;
mod ect;
mod gate;
/// 数据中枢机器人：通道微观物理量账本（逐帧平滑速度/间隔/停滞 + 500ms 结算振荡率）。
mod hub;
mod merge;
mod plan;
mod pool;

pub(in crate::server::mitm) use crew::{chain_fetch, DirectLeg};
pub(crate) use crew::discover_template;
pub(in crate::server::mitm) use gate::{enter, range_bytes, Source};
pub(in crate::server::mitm) use pool::{direct_load_key, load_of, ChannelGuard};

// 纯逻辑判定只给单测用：生产路径走 enter → pool::acquire_small，不留死导出。
#[cfg(test)]
pub(super) use dispatcher::schedule;
#[cfg(test)]
pub(super) use ect::{ect_score, quick_done_bps};
#[cfg(test)]
pub(super) use pool::active as detector_active;
#[cfg(test)]
pub(crate) use gate::{admissible, is_download_class, source_of};
#[cfg(test)]
pub(crate) use plan::{segments_for, ECT_THRESHOLD};
#[cfg(test)]
pub(crate) use pool::{is_pool_closed, parse_total, plan_small, Probe};

#[cfg(test)]
#[path = "../../tests/server/mitm/download.rs"]
mod tests;
