# DOWNLOAD.md 与代码的修正清单

> 整理日期：2026-11-27 · 依据：`cargo test` 267 passed / 0 failed / 7 ignored 的当前代码
> 用途：把 `docs/DOWNLOAD.md` 里**Plan 与代码不符**的点逐条标位置，供后续按条修正。本清单只记录，不改源码。
> 标注格式：**文档位置** = `docs/DOWNLOAD.md` 的章节/行；**代码位置** = `src/` 下的文件与行。

---

## 一、文档与代码不符（按修正优先级排）

### 1. §4.3 整套"模块接口（草案签名）"没落地

- **文档位置**：§4.3 `:115-174`（`gate::enter` / `pool::acquire` / `PoolOutcome` / `ensure_channels` / `ChannelPanel{channels,total}` / `ChannelReadout{active,done_ms,...}` / `dispatch(segs,source,panel,log)` / `cutter::cut_plan`）
- **代码位置**：`download/mod.rs:23` 只导出 `gate::{enter, Source}`；`gate.rs:62-67` 实际签名 `enter(log, out, host, info)`，比草案少 `replay`；`pool.rs:70-75` 实际是 `acquire_small(log, out, host, info)`，返回 `Result<Option<Response>, String>`，没有 `PoolOutcome`；全仓搜 `ensure_channels`、`ChannelReadout`、`cut_plan` 零命中；派发器实际是两个入口 `dispatch_no_range` / `dispatch_range`（`dispatcher.rs:504, 577`）；`ChannelPanel` 只有 `channels` 一个字段（`dispatcher.rs:57-59`）。
- **修正方向**：把 §4.3 换成真实签名；若草案要保留，明确标注"未实现，仅示意"。

### 2. "派发器绝不建通道，通道池是唯一来源；带 Range 通知池建齐"

- **文档位置**：§4.1 `:65`（pool.rs 描述）、§4.2 硬边界1 `:109`、§5.2 `:189-204`、§10 决策1 `:425`
- **代码位置**：`dispatcher.rs:96-128` `ensure_panel` 自己 `builder::connect` 建每家镜像 h2 + `pool::gather_channels` 要直连；`dispatcher.rs:105, 120` 两处 `ensure_panel` 调用就在 `dispatch_no_range` / `dispatch_range` 内部。全仓没有 `ensure_channels`。
- **修正方向**：文档改成"派发器前置自己调 builder + 直连池建面板"；或按文档目标把建通道收进池，代码另改（需先定，见第四节）。

### 3. §5.2 "面板已有就复用"的入口守卫不存在

- **文档位置**：§5.2 `:194-202` 伪码的"否 → 直接用现有面板"、§4.2 图 `:88-90`
- **代码位置**：`dispatcher.rs:587-588` / `:512` 每次 dispatch 都无条件 `ensure_panel`，没有"面板非空就跳过"的分支。
- **修正方向**：文档删掉该守卫描述，或代码补面板复用。

### 4. "带 Range 大小已知、不探大小"

- **文档位置**：§1.1 G5 `:19`、§4.2 硬边界3 `:111`、§5.1 `:187`、§5.2 `:191,197`、§6.3 `:331`、§10 决策4 `:428`
- **代码位置**：`dispatcher.rs:586` `dispatch_range` 第一句 `let total = probe_total(log, out, host, base).await?` —— 带 Range 仍探了一次单字节，只为拼 `content-range` 的 `/total`。
- **修正方向**：文档承认"区间长度不探，但为拼响应头 `/total` 探一次"；或代码改成从上游头拿 total 不额外探。

### 5. §5.3 "n = active=false 的静止通道"

- **文档位置**：§5.3 `:218`
- **代码位置**：`dispatcher.rs:381-387` candidates 来自 `idle` 列表 + `cooldown` 过滤；`Channel`/`ChannelPanel`（`dispatcher.rs:52-59`）没有 `active` 字段；`detector::active` 只在 `#[cfg(test)]` 导出（`mod.rs:26`）。
- **修正方向**：文档把 n 的定义改成"idle 且未冷却的通道数"。

### 6. §7 三阶段的测试数字

- **文档位置**：§7 `:350` 写 269、`:351` 写 273、`:352` 写 269（三个数互相矛盾）
- **代码实际**：当前 `cargo test` = **267 passed / 0 failed / 7 ignored**（共 274）。
- **修正方向**：三处统一成实际数字，或改成"以当次 `cargo test` 为准"不再硬编码。

### 7. §8 五条端到端集成测试

- **文档位置**：§8 `:403` "不带R大/中/小 + 带R外部(冷面板) + 带R内部(冷面板) 五条端到端"
- **代码位置**：`src/tests/server/mitm/download.rs` 全是纯逻辑单测（gate 判据、分档、ECT 阈值、schedule），无端到端集成测试。
- **修正方向**：文档标注"未实现"，或补测试。

### 8. §5.6 "抢占：ttfb_ms 过阈值"

- **文档位置**：§5.6 `:291`
- **代码位置**：`cutter.rs:63` `no_first = v.first_at.is_none() && waited >= preempt_after(2s)`，用的是"没收到首帧 + 等待时长"，不读 `ttfb_ms`。
- **修正方向**：文档改成"派出 2s 未收首帧，或有流但字节停滞 2s"。

### 9. §9 "前置建通道失败 → 明确超时 + 单流直连降级"

- **文档位置**：§9 风险表 `:412`
- **代码位置**：`dispatcher.rs:513-515, 589-591` 面板为空直接 `return None` 交回总机原链路；download 内部没有"单流直连降级"分支。
- **修正方向**：文档改成"面板空 → 回原链路，由总机兜底"。

### 10. §1.2 "不保留 hyper，带 Range 旧直通一并迁进派发器"

- **文档位置**：§1.2 `:28`、§5.2 `:208`
- **代码位置**：`gate.rs:73-79` 开区间/多区间/单字节探片仍 `return None` 回原链路，原链路走 `mirror_or_direct` / `get_direct`（hyper）。即旧带 Range 路径**部分保留**。
- **修正方向**：这一条与第二节的新规格直接相关，按新规格改文档。

---

## 二、外部下载器探大小请求：本次确定的目标行为

> 这是你本次给的规格，作为修正的**目标口径**。下面把目标行为、现状链路、要改的位置写清楚。

### 目标行为（大白话，已定口径）

1. **总机交给 download**：外部下载器探大小的请求（`Range: bytes=0-0` 这类单字节），总机照常交给 `download`，不拦在门外。
2. **直接找直连通道池要通道**：download 的通道池向 `crate::pool` 要一条直连通道；有就复用，不另建、不转别的链路。
3. **原地请求、要什么给什么**：拿客户端**原请求**（原 URL / 原 Range / 原头）在这条通道上原样发一次，上游回什么就交什么——请求 `bytes=0-0` 就回那一字节的 206，不改成交付全量。
4. **当作单流**：这类请求按 ≤128KB 不切的单流处理——不探大小、不切片、不建面板、不进派发器。
5. **只有 ≤128KB 一档，没有 10KB 细分**：10KB 探针是"无 Range 探大小"那条路的内部实现，跟探片请求无关；探片请求不需要先探 10KB 再决定怎么拉。

### 现状链路（逐行）

| 环节 | 代码位置 | 现在做了什么 |
|---|---|---|
| 总机进门 | `switchboard.rs:32-36` | 已经先调 `download::enter`，**符合目标1** |
| 门拒绝探片 | `gate.rs:73-79` | `is_probe_range` → `return None` **打回原链路**，与目标1冲突 |
| 探片判据 | `merge.rs:55-58` | `is_probe_range` 判 `a == b`（如 `bytes=0-0`） |
| 要通道（现成能力） | `pool.rs:77`、`mod.rs:550-559` | `crate::pool::gather_channels(host,1)` / `get_direct` 都是找直连通道池要通道，**符合目标2**；`stream_on`（`upstream.rs:142-150`）就是原请求直发 |
| 单流直发（现成能力） | `mirror.rs:444-452` | 老链路对探片已是"直连第一棒、单流"，`big=false` 不切片——**目标3/4 的行为在老链路里现成** |
| 探针逻辑（不适用） | `pool.rs:82-89,114-117,143-147` | 这是 `acquire_small` 给**无 Range** 探大小用的；探片请求区间已知（1 字节），不该走这条，也就不存在"10KB–128KB 打回"的问题 |

### 按目标要动的位置（清单，暂不改）

| 序号 | 位置 | 改动方向 |
|---|---|---|
| N1 | `gate.rs:77-79` | 去掉 `is_probe_range` 打回，让单字节探片留在 download |
| N2 | `gate.rs` 进门后加一条单流分支（或 `pool.rs` 加 `probe_direct`） | 识别探片 → 找 `crate::pool` 要一条直连通道 → 原请求 `out` 经 `stream_on` 原样发 → 上游响应原样回；不加探针、不切片、不建面板 |
| N3 | `docs/DOWNLOAD.md` §5.1 `:187`、§5.2 `:208`、§6.3 `:326-334`、§7 阶段②口径 `:367`、§9 风险表 | 把"单字节探片仍回原链路"改成新规格 |

### 已定口径（不再抛回）

- **交付形态**：要什么给什么——原请求原样发，上游回什么交什么；`bytes=0-0` 回 1 字节的 206，不改成 200 全量。
- **单流档位**：只有 ≤128KB 一档，没有 10KB 细分；不先探 10KB 再决定怎么拉。
- **原地请求**：用客户端原请求直发到复用的直连通道；有通道就直接复用，不存在"转链路"这种事。

---

## 三、已实现、无需修正（核对通过）

- 目录收敛 `download/`：§4.1 ✅
- 四类白名单 + GET 门：§5.1 / `gate.rs:13,54` ✅
- 4MB 硬边界、32 片：§5.5 / `plan.rs:5`、`dispatcher.rs:25,516` ✅
- n/m 调度 + 按 avg 二次切片、剩余不足 avg 整片保留：§5.3 / `dispatcher.rs:60-93` ✅
- 分来源（外部直回 / 内部进 merge）：§5.2 / `dispatcher.rs:594-628` ✅
- 切尾三规则 + 1s 防抖 + 统一 `merge::cut` 执行口：§5.6 / `cutter.rs:52-105`、`dispatcher.rs:288-332`、`merge.rs:620` ✅
- 稳态 350ms+150ms 窗口：§5.4 / `merge.rs:14-15` ✅
- 冻结本拍跳过、全冻结放行一条：`dispatcher.rs:359-380` ✅
- 带 Range 不预切（整段 `vec![(0, len)]`）：§5.3 / `dispatcher.rs:629-630` ✅
- 镜像 query 编码、release 判据复用 route、200/206 响应头过滤共用：本轮已提交 `5395023` ✅

---

## 四、落地结果（2026-11-27，"按方案补齐代码"之后）

第一节 10 条的最终处理：

| 条 | 处理 | 落地位置 |
|---|---|---|
| 1 草案签名没落地 | **部分落地**：`ensure_channels` 已建、面板缓存已加；`done_ms`/`quick_done` 已新增记账；其余签名见本节末尾"未实现" | `pool.rs` `ensure_channels`/`PANEL_CACHE`；`mirror.rs` `done_ms`/`quick_done`；`dispatcher.rs` `apply_fed` |
| 2 派发器建通道 | **已补齐**：建通道搬进 `pool::ensure_channels`，派发器只管要面板 | `pool.rs` `ensure_channels`；`dispatcher.rs` 两入口改用 `super::pool::ensure_channels` |
| 3 面板复用守卫 | **已补齐**：面板按 `chain_host` 缓存，TTL 5s；读数不缓存，实时读 | `pool.rs` `PANEL_CACHE`/`PANEL_TTL` |
| 4 带 Range 探大小 | **已补齐**：去掉 `probe_total`，响应头分母写 `*` | `dispatcher.rs` `dispatch_range` |
| 5 n = active=false | **已补齐**：candidates 加 `detector::active` 过滤 | `dispatcher.rs` candidates |
| 6 测试数字 | 纯文档记录错误，待改文档 | `DOWNLOAD.md` §7 |
| 7 端到端测试 | 未补（纯逻辑单测足够，实机验证另做） | — |
| 8 ttfb_ms 抢占 | **已补齐**：按 `first_at - begin` 算首字节耗时，超阈值抢占 | `cutter.rs` `decide` |
| 9 单流直连降级 | **已补齐**：面板空先 `probe_direct` 单流兜底 | `dispatcher.rs` 两入口 |
| 10 旧直通全迁 | 维持现状：开区间/多区间回原链路（本次决策已定） | `gate.rs:74-79` |

**未实现的两处草案签名（明确标注，不再改代码）**：

- `gate::enter(..., replay)`：总机现有调用只传 4 个参数，download 门不消费 replay（带 Range 走派发器、无 Range 走池），加了是无用参数。
- `dispatcher::dispatch(segs, source, panel, log)` 单一入口：现有 `dispatch_no_range` / `dispatch_range` 参数语义不同（一个要 total、一个要 base/len/source），合并会把"有 Range / 无 Range"决策塞进派发器，与"派发器只管派发"冲突。

验证：两步各跑全量 `cargo test`，均为 **267 passed / 0 failed / 7 ignored**。本轮改动未提交。
