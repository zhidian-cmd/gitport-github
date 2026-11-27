//! download：四类大文件的统一 h2 通道下载器（见 docs/DOWNLOAD.md）。
//!
//! 分层：gate 门（四类白名单 + 带不带 Range 分岔）→ pool 通道池（唯一通道来源，探大小）
//!       → dispatcher 派发器（ECT 竞速，n/m 调度）→ cutter 切尾 → merge 合并交付。
//!
//! 状态：三阶段已接线。gate 四类分岔 → pool <4MB 闭环 / 探大小 → dispatcher n·m 调度
//! → cutter 抢占·对半切·shed，切下的尾回握持队列重派；任何一步失败回原链路。

mod builder;
mod cutter;
mod detector;
/// 段请求模板与直连段拉取：只服务 download 内部；旧多段切片入口已删除。
mod direct_split;
mod dispatcher;
mod gate;
mod merge;
/// 镜像链/记账原语：物理归位到 download/，旧链路与 WebUI 校准经 mitm 重导出借用。
pub(crate) mod mirror;
mod plan;
mod pool;
mod timer;

pub(crate) use gate::{enter, Source};
// 纯逻辑判定只给单测用：生产路径走 enter → pool::acquire_small，不留死导出。
#[cfg(test)]
pub(super) use detector::{active as detector_active, frozen as detector_frozen};
#[cfg(test)]
pub(crate) use dispatcher::schedule;
#[cfg(test)]
pub(super) use timer::{ect_score, quick_done_bps};
#[cfg(test)]
pub(crate) use gate::{admissible, is_download_class, source_of};
#[cfg(test)]
pub(crate) use plan::{segments_for, ECT_THRESHOLD};
#[cfg(test)]
pub(crate) use pool::{is_pool_closed, parse_total, plan_small, Probe};

#[cfg(test)]
#[path = "../../../tests/server/mitm/download.rs"]
mod tests;
