# `download/` 目录重构技术方案

> 状态：三阶段全部接线（gate / pool <4MB 闭环 / 派发器 n·m 调度 / 切尾器三规则）· 版本 v4.3 · 2026-11-27
> 范围：大文件下载链路（release / codeload / 视频 / 图片）
> 一句话：**通道池是通道的唯一供给方，派发器为 ECT 竞速而生**。不带 Range 的 URL 进通道池：探大小，**<4MB 通道池自己处理完（分片也只走直连，不给派发器）**，>4MB 建齐镜像+直连通道、切 32 片交派发器握持队列。带 Range 的 URL 直接进派发器，大小从 Range 头已知；但派发器启动前必须先让通道池把通道建齐——派发器自己不探大小、不建通道，只对已就绪的面板做 ECT 分派。

---

## 1. 目标与非目标

### 1.1 目标

| 编号 | 目标 | 验收口径 |
|---|---|---|
| G1 | 目录收敛 | 下载能力集中到 `src/server/mitm/download/`，`mitm/` 根下不再平铺下载 mod |
| G2 | 四类进门 | 总机只送 release / codeload / 视频 / 图片；小文件不进门、不探大小 |
| G3 | 通道池是唯一通道来源 | 所有下发通道（镜像 + 直连）只从通道池出；不带 Range 自动建、带 Range 由派发器触发前置建 |
| G4 | 4MB 硬边界 | <4MB：通道池全程自己处理，分片也不进派发器；>4MB：32 片进派发器握持队列 |
| G5 | 带 Range 直达派发器 | 大小从 Range 头已知（`range_bytes`/`parse_range`），不探；启动前通知通道池建齐通道 |
| G6 | 派发器纯 ECT 竞速 | 只做分来源 + n/m 调度 + 盯面板派发；不探大小、不建通道 |
| G7 | 切尾器 | 盯面板切慢段尾，借参考项目 planner + shed，与派发器合作维持稳定 |

### 1.2 非目标（明确不做）

- **不落盘、不做断点续传**：代理流式转发；参考项目磁盘层 / resume / 稀疏文件不吸收。
- **不做 DNS 地址竞速**：上游 IP 来自 `routes.json` 的 `ips` 段；镜像 IP 由 builder 现场系统 DNS 解析。
- **不动会话域、页面缓存、风控重试**：与下载无关。
- **不保留 hyper 在下载链路**：带 Range 旧直通一并迁进派发器（§5.2）。

---

## 2. 现状（代码事实，带行号）

| 文件 | 职责 | 关键入口 |
|---|---|---|
| `switchboard.rs` | URL 级分诊 | `dispatch` (`:17`) |
| `direct_split.rs` | 现状（阶段③后）：只留 `Tpl` + `fetch_segment` 段请求底座；旧多段直连入口已删 | `Tpl`、`fetch_segment` |
| `mirror.rs` (1867 行) | 镜像链 + 直连腿编排、ECT、切片、在途账、拨段 | `chain_fetch` (`:400`)、`split_download` (`:866`)、`range_bytes` (`:291`)、`pick_mirror` (`:200`) |
| `merge.rs` | 合并交付、握持放行、慢段让尾、停滞收尸 | `MergeBody` (`:259`)、`parse_range` (`:41`)、`split_even` (`:24`)、`rebalance` (`:508`) |
| `pool/mod.rs` | 直连通道池：收 host → 给通道 id | `get_or_build` (`:1057`)、`gather_channels` (`:1325`) |
| `dial.rs` | 拨号 + TLS + ALPN h2 | `dial_tls_simple` (`:317`) |

**痛点**：① `mirror.rs` 1867 行职责混杂；② 通道池无"URL→数据"抽象，镜像走 hyper 共享池；③ 速度读数只有 `steady_rate_bps`/`ramp_ms`（`mirror.rs:38,96`），无面板化采样，切尾信息不足。

---

## 3. 参考项目精华（`misterdownloadmanager-main`）

- **首连接即探针**（`download.rs:3-6`）：普通 GET 拿总长，body 就是文件开头 `[0,X)`，不丢弃。
- **动态 planner**（`planner.rs`）：① 空闲连接拿未分配段 ② 抢占未收首字节的段（`preempt_after`, `:106`）③ 最大段对半切、取上半（`:212-224`，`min_split` 保底）。
- **慢连接 shed**（`download.rs:71-76`）：`SHED_GRACE=2s`、速度低于单连接能力 1/`SHED_RATIO`(=1/4)、按自身节奏剩余 `SHED_LEFT=2s` 以上 → 重连。
- **速度窗口**（`download.rs:64-68`）：`BEST_AFTER=100ms`、`LINK_WINDOW=1s`。
- **丢弃**：磁盘落盘 / resume / DNS 竞速 / FTP / UI（代理流式转发 + IP 来自 routes.json）。

---

## 4. 目标架构

### 4.1 目录结构

```
src/server/mitm/download/       ← 新目录（mirror.rs 已归位至此）
├── mod.rs          ← 门：四类白名单；按带不带 Range 分岔
├── gate.rs         ← 分流：四类复核；带 Range → 派发器；不带 → 通道池
├── pool.rs         ← 阶段①已落地：唯一通道供给方；首连接即探针；<4MB 自闭环（≥4MB 回原链路）
├── detector.rs     ← 阶段②已落地：流检测器（归零=转闲 / 有流字节停滞=冻结）
├── timer.rs        ← 阶段②已落地：ECT 打分 + 快完成速度样本（稳态沿用 MirrorLoad 既有窗口）
├── builder.rs      ← 阶段②已落地：镜像机器人（settings 链 → DNS → TCP+TLS → h2，仅前置可调用）
├── dispatcher.rs   ← 阶段②已落地：派发器（ECT 竞速 + 分来源 + n/m 调度 + 二次切片）
├── cutter.rs       ← 阶段③已落地：切尾器（抢占 / 对半切 / shed，切口统一走 merge::cut）
├── mirror.rs       ← 已从 mitm/ 根归位：记账原语 + mirror_request + drive_split；旧链经 mitm 重导出借用
├── merge.rs        ← 已从 mitm/ 根归位：MergeBody / 切尾切口 / Range 解析；生产调用方全在 download 内
└── direct_split.rs ← 已从 mitm/ 根归位：只留 Tpl + fetch_segment；旧多段直连入口已删，不再对外暴露
```

### 4.2 职责边界（本次重划的核心）

```
                    总机 switchboard
                          │ 只送四类：release / codeload / 视频 / 图片
                          ▼
                  ┌──────────────────┐
                  │   gate 门        │  按带不带 Range 分岔
                  └───┬──────────┬───┘
         不带 Range   │          │   带 Range（大小已知，不探）
                      ▼          ▼
   ┌────────────────────────┐   ┌───────────────────────────────┐
   │ 通道池（唯一通道来源） │   │ 派发器启动前置：               │
   │ · 找直连池要通道       │   │ 若面板无通道 → 通知通道池建齐 │
   │ · 首连接即探针探大小   │   │ （Range 已知 → 不探大小）     │
   │ · <4MB: 只直连,自己处理│   └──────────────┬────────────────┘
   │   分片也不给派发器     │                  │ 面板就绪
   │ · >4MB: 建镜像+直连    │                  ▼
   │   切32片→派发器握持队列│   ┌───────────────────────────────┐
   └───────────┬────────────┘   │ 派发器（纯 ECT 竞速）         │◄──32片
               │ 32片+面板      │ ① 分来源(外部直回/内部合并)   │
               └───────────────►│ ② n/m 调度 + 二次切片         │
                                │ ③ 盯面板逐片派发             │
                                └──────┬─────────────┬─────────┘
                                       ▼             ▼
                        ┌──────────────────┐  ┌──────────────────┐
                        │ 切尾器(盯同面板) │◄►│ merge(内部代理)  │
                        │ 抢占/对半切/shed │  │ 按字节序交付     │
                        └──────────────────┘  └──────────────────┘
```

**五条硬边界**：

1. **通道池是通道的唯一供给方**：镜像通道、直连通道都从池里出；派发器自己绝不建通道。不带 Range 的 URL 进池自动建；带 Range 的由派发器在启动前触发池建齐。
2. **4MB 硬边界**：<4MB 全程通道池自己闭环——分片只在那条直连 h2 上开多 stream，**不进派发器、不进面板**；>4MB 才建齐镜像+直连通道、切 32 片交派发器**握持队列**。
3. **带 Range 大小已知**：派发器从 `bytes=lo-hi` 直接算区间长度（`hi-lo+1`），无需探大小往返。
4. **派发器为 ECT 竞速而生**：输入只有"已知大小的片 + 已就绪的面板"，输出派发决策；分来源、n/m 调度、盯面板派发是它全部职责，不探大小、不建通道。
5. **切尾器与派发器共享面板**：切尾器只读面板判断切谁，切下的尾交回派发器重派；派发器管"发"，切尾器管"调"。

### 4.3 模块接口（草案签名）

> **落地状态（2026-11-27）**：`ensure_channels`、`ChannelPanel` 的通道供给、`done_ms`/`quick_done` 读数、面板 TTL 缓存已落地；其余签名仍是纸面草案。
> 明确不实现的两处：`gate::enter` 的 `replay` 参数（门不消费重放 body）、`dispatcher::dispatch` 单一入口（与"派发器只管派发"冲突，实际保留 `dispatch_no_range`/`dispatch_range` 两入口）。`ChannelReadout`（含 `ch: H2Channel`）和 `cut_plan` 代码里没有对应类型，读数仍实时读 `mirror_load`。差异逐条见 `docs/DOWNLOAD_修正清单.md` 第四节。

```rust
// gate.rs
pub(super) async fn enter(
    log: &LogFn, out: &Request<BoxBody>, host: &str,
    info: &UpstreamInfo, replay: &Option<Bytes>,
) -> Result<Option<Response<BoxBody>>, String>;

// pool.rs —— 通道的唯一供给方
pub(super) async fn acquire(          // 不带 Range：探大小 + 建通道
    url: &str, host: &str, log: &LogFn,
) -> Result<PoolOutcome, String>;

pub(super) enum PoolOutcome {
    Small(Response<BoxBody>),                    // <4MB：池自己处理完，不给派发器
    Large(ChannelPanel, Vec<(u64, u64)>),        // >4MB：面板 + 32 片 → 派发器握持队列
}

pub(super) async fn ensure_channels(  // 带 Range：不探大小，按区间长度建齐通道
    host: &str, range_len: u64, log: &LogFn,
) -> Result<ChannelPanel, String>;

pub(super) struct ChannelPanel { channels: Vec<ChannelReadout>, total: u64 }
pub(super) struct ChannelReadout {
    ch: H2Channel,
    active: bool,        // 有流在跑；归零=片下完→false→通道转闲可派新片
    done_ms: Option<u64>,// 下完耗时 [首字节,归零]，不含爬坡，必 <500ms
    quick_done: bool,    // 极快完成标记：拿不到 350ms 窗口速度，用 done_ms 算速度供 ECT
    ttfb_ms: u64,        // 爬坡
    steady_bps: u64,     // 350ms+150ms 窗口稳定速度，后每100ms刷新
    frozen: bool,        // 有流但字节停滞（≠下完），切尾对象
}

// detector.rs + timer.rs —— 面板读数来源
// 事件序列：静止 → 有流 → 首字节(爬坡)
//   ├ 归零(下完): 记[首字节,归零]耗时(不含爬坡)→quick_done速度样本→通道转闲, 无尾可切
//   └ 流持续: 350ms后150ms窗口算速→每100ms刷新; 有流但Δbytes=0→冻结(切尾)

// builder.rs —— 仅 pool 调用
pub(crate) async fn connect(mirror_base: &str, log: &LogFn) -> Result<H2Channel, String>;

// dispatcher.rs —— 派发器（纯 ECT）；前置：面板已由通道池就绪
pub(super) enum Source { ExternalDownloader, InternalProxy }

pub(super) async fn dispatch(
    segs: Vec<(u64,u64)>,           // 带 Range 由 Range 切得；不带由 pool 切 32 片
    source: Source,
    panel: &ChannelPanel,           // 必给：启动前通道池已建齐（不再有 None）
    log: &LogFn,
) -> Result<Response<BoxBody>, String>;
// 入口守卫：panel 为空 → 先调 pool::ensure_channels 建齐，再进本函数（§5.2）
// 内部逻辑见 §5.3 的 n/m 调度

// cutter.rs
pub(super) fn cut_plan(panel: &ChannelPanel, now: Instant) -> Vec<Cut>;

// merge.rs —— 仅 InternalProxy 用
MergeBody::new / feed / queue_fill / take_fill / rebalance / reap_stalled
```

---

## 5. 关键机制设计

### 5.1 gate 门：四类白名单 + 带不带 Range 分岔

**只送四类**：release（`release-assets` / `github.com/releases/download/...`，`route.rs:527,532`）、codeload、视频、图片（`gate.rs` 四类判据）。头像（avatars）、raw、gist、普通资产已知是小文件，不进门，也不做多段直连——多段要先探一次大小，纯浪费往返，直接单流。

**分岔**：

- 不带 Range → 通道池（`acquire`）：首连接即探针探大小 → <4MB 池自己处理完（不给派发器）/ >4MB 建齐通道、切 32 片交派发器。
- 带 Range → 单字节探片（`bytes=a-a`）走单流直发：通道池找直连通道池要一条通道，原请求原样发、原样回，不探大小、不切片、不建面板（§6.3）；其余闭区间 → 派发器（`dispatch`），大小从 Range 头直接得，入口守卫先确认面板有通道（§5.2）。

### 5.2 带 Range：派发器启动前先让通道池建齐通道

带 Range 的 URL 不经过通道池的"探大小"环节，所以派发器刚收到请求时，面板里可能一条通道都没有。**没有通道就没法分派**——这是本次新增的前置步骤：

```
派发器入口守卫：
  面板为空？
  ├─ 是 → 通知通道池 ensure_channels(host, range_len)
  │       · Range 已知 → 不探大小
  │       · 找直连池要直连通道；>4MB 叫 builder 建每镜像一条 h2
  │       · 挂检测器+计时器 → 产出完整 ChannelPanel → 交回派发器
  └─ 否 → 直接用现有面板
派发器开始 ECT 分派
```

**为什么放在派发器之外**：派发器为 ECT 竞速而生，它不该有"探大小/建通道"的代码。通道池是通道的唯一供给方，建通道这件事统一在池里做。派发器只是在启动前**通知**池把通道备齐——面板就绪是它运行的硬前提，不是它内部的一个分支。

**区间长度决定建什么通道**（沿用 §5.5 的 4MB 边界）：Range 区间 ≤4MB → 池只备直连通道；>4MB → 池备齐镜像 + 直连通道。派发器拿到的面板永远是"已经建好的"，它不处理"半就绪"状态。

**探片例外**：单字节探片（`bytes=a-a`）是外部下载器探总长，区间只有 1 字节，不值得建面板/切片/记分。总机照常交给 download，门识别后走通道池单流直发——找直连通道池要一条通道，原请求原样发、原样回（§6.3）。只有这条带 Range 路径不进派发器。

**旧路要迁**：其余带 Range（非探片）走 hyper 直通 / 校准期每家一片（`switchboard.rs:31-47`、`mirror.rs:901`），本次一并迁进派发器，不再留独立带 Range 路径。

**来源决定出口**：外部下载器的片直接回（下载器自己按 Range 拼）；内部代理（如浏览器视频拖动）的片进 `MergeBody` 合并后回。

### 5.3 派发器：纯 ECT + n/m 调度（核心）

派发器拿到"已知大小的片 + 已就绪面板 + 来源标记"，先分来源，再做 n/m 判定：

**变量定义**：

- **n** = 面板里**没有数据在跑**的通道数（静止通道）：镜像 + 直连合计，`active=false` 的那些。
- **m** = 派发器**自己手里还没分出去的片数**（握持队列里的片）；>4MB 路径初始为 32。

**调度规则**：

| 条件 | 动作 |
|---|---|
| **m > n** | 从握持片里取**字节数最大的前 n 个**，分给 n 条静止通道（镜像 + 直连各一条）**测速**（每通道一片，同批出速度样本）。其余 m−n 片继续握持。 |
| **m < n** | 算平均每片字节数 `avg = m 片字节总数 ÷ m`；从 m 片里**最大的那片开始二次切片**，按 avg 大小切，直到切不出为止；然后从**次大的那片**开始同样切。切完的片数变多，再逐片分给静止通道。 |
| **m == n** | 每片一条静止通道，直接一一对应派出（同 m>n 的退化）。 |

**二次切片示意**（m < n，设 m=2、n=4）：

```
原握持: [片A 800KB, 片B 400KB]  → avg = 1200/2 = 600KB
从最大的片A切: 按 avg=600 切 → [600KB) + 尾 200KB（不足 avg, 留作一片）
从次大片B切: 400KB < 600KB, 切不出, 保留整片
结果: [600, 200, 400] 共 3 片 → 分给 3 条静止通道
```

> 二次切片的意图：通道比片多时，把大片拆小喂饱空闲通道，让每条通道都跑起来出速度样本；从大到小切保证先动最占字节的那片，避免大段拖尾。

**派发执行**：

- 每派出一片前读面板：`frozen`（有流但字节停滞）的通道跳过；`quick_done` 的通道用下完耗时算的速度（极快情况没有窗口速度）；其余按 `steady_bps` + 爬坡挑（复用 `pick_mirror` 的 score 思路，`mirror.rs:199-218`）。
- 逐片 `charge` 记在途（`mirror.rs:133`），再起流——逐片才能让下一片看到前片的占用。
- 外部下载器来源：片数据直接回，不进 merge；内部代理来源：`merge.feed` 接管。

### 5.4 探测器时序（面板读数来源）

**先分清两个事件**（此前把归零判成冻结，是判反了）：

| 事件 | 含义 | 计时器动作 | 后续 |
|---|---|---|---|
| **流数归零** | 流结束 = **这一片已经下完**（通道快或片小），不是卡住 | 记 `[t1(首字节), 归零]` 的**字节下完耗时** + 字节数 → 速度样本（计时从首字节起，**不含爬坡**，爬坡单记 `ttfb_ms`）；标 `quick_done`——极快时拿不到 350ms 窗口速度，靠这个样本补上 | `active=false`，通道转闲，派发器可派新片；**片已下完，无尾可切**，切尾器不碰它 |
| **冻结** | 流**还在跑**但字节不增长（窗口内 Δbytes=0） | `frozen=true`，停止按窗口算速 | 不派新片；切尾器切它的尾（不直接断连） |

```
t0  流检测器探到"有流在跑"（通道此前静止）→ 叫通道计时器开工
t1  探到首字节 → 计时器记爬坡 = t1 - t0
    ├─ 路径A · 流在 500ms 内归零（下完，快通道 / 小片）
    │    → 记 [t1, 归零] 下完耗时（不含爬坡）+ 字节数 → 速度样本(quick_done=true)
    │    → 极快情况拿不到 350ms 窗口速度, 用这个样本供 ECT 挑家
    │    → active=false, 通道转闲 → 派发器可派新片；无尾可切
    └─ 路径B · 流持续（大片）
         ├─ [t1+350ms, t1+500ms] 150ms 内字节数 → steady_bps
         │    （350ms 后每 100ms 滚动刷新面板）
         └─ 有流在跑但窗口内 Δbytes=0 → frozen=true（冻结，不是下完）
              → 不派新片；切尾器切它的尾，不直接断连
```

判据：静止不计时；**归零=下完**（从首字节起算下完耗时、**不含爬坡**，爬坡单记 `ttfb_ms`；极快情况拿不到 350ms 窗口速度，用这个样本补上供 ECT 挑家；通道转闲、无尾可切）；**冻结=有流但字节停滞**（才是切尾对象）；350ms+150ms 窗口算稳定速度，之后每 100ms 刷新。

### 5.5 通道池建连 + 4MB 闭环

```
普通 GET 首连接即探针 → 得 total + 开头 body
  → <4MB: 通道池自己处理完 —— 只在那条直连 h2 上开多 stream 分片
           (2/3/4/8/16 片), merge.feed 交付; 分片不进派发器、不进面板
  → >4MB: builder 给每镜像建 h2 + 直连腿 → 面板 → 切 32 片
           → 32 片进派发器握持队列, 由 n/m 调度逐批放出
```

**<4MB 为什么不给派发器**：只有直连一条通道，没有 ECT 竞速的对象；送派发器只会多一道握持/调度/面板读取的开销。池自己切片、自己 `merge.feed`，闭环最短。

**builder**：从 `pool::mirror_chain()` 取镜像链；链由启动时 `sync_custom_mirrors` 按 `settings.json` 的 `workerMirrors` 注册表过滤 `on && !invalid` 灌入（`settings.rs:1439 worker_mirrors`、`pool/mod.rs:1419-1422`）→ 系统 DNS 解析域名成 IP → TCP（`dial.rs:235` 闸门）→ TLS + ALPN h2（`dial.rs:208/317`）→ H2Channel。**不读 routes.json**：里面的镜像只作为老配置迁移来源，加载时收编进注册表（`pool/mod.rs:493-526`），运行时"哪些镜像开着"以注册表为准；URL 模板也从 `settings.mirror_template`（`mirror.rs:1536`）读。IP 来自系统 DNS 现场解析，不用 routes.json 的 `ips` 段（那是 GitHub 边缘 IP）。只有 pool 能调 builder。

**<4MB 分档**（一条直连通道多 stream）：≤128K 单流 / 128–256K 两片 / 256–516K 三片 / 516K–1M 四片 / 1–2M 八片 / 2–4M 十六片。

### 5.6 切尾器

读同一面板，判断切谁，切下的尾交回派发器握持队列。借参考项目三规则：

1. **抢占**：已派片但迟迟不收首字节（`ttfb_ms` 过阈值）或 `frozen=true`（有流但字节停滞）→ 收回重派（借 `preempt_after`, `planner.rs:106`）。注意 `active=false` 若因**流归零那是片已下完**，不抢占、不切尾。
2. **对半切**：最大未完成段对半切、尾半交快通道（借 `planner.rs:212-224`，`min_split` 保底）。
3. **shed 慢连接**：速度低于面板最优 1/4（`SHED_RATIO`）且按自身节奏剩余过长 → 切尾重派（借 `download.rs:71-76`）。

与派发器合作：派发器"发"，切尾器"调"，切下的尾进派发器握持队列，走 §5.3 的 n/m 调度重派。

### 5.7 merge 合并

仅**内部代理**来源用：`MergeBody`（`merge.rs:259`）迁入，按字节序交付、缺口 `queue_fill→take_fill` 补发、慢段 `rebalance` 让尾、停滞 `reap_stalled` 收尸。外部下载器来源不进 merge。<4MB 池自闭环也走 merge 交付，但不经过派发器。

---

## 6. 数据流

### 6.1 不带 Range 大文件（>4MB）

```
总机(四类) → gate → 通道池 acquire
  → 首连接即探针: 普通GET拿 total + 开头 body
  → >4MB: builder 每镜像建 h2 + 直连腿 → 挂检测器+计时器 → ChannelPanel
  → 切 32 片 → 派发器握持队列(InternalProxy)
  → n/m 调度 → 盯面板逐片派发 → merge.feed
  → 切尾器盯面板切慢段 → 尾回派发器
  → 按字节序交付浏览器
```

### 6.2 不带 Range 中小文件（<4MB）

```
总机(四类) → gate → 通道池 acquire → 首连接即探针拿 total + 开头 body
  → <4MB: 不建镜像通道, 只那条直连 h2 多 stream(2/3/4/8/16片)
  → merge.feed → 交付浏览器
  （池自闭环: 不建面板、不进派发器、不给派发器任何片）
```

### 6.3 带 Range（外部下载器）

**单字节探片（`bytes=a-a`，探总长）**：

```
总机(四类) → gate → 通道池 probe_direct
  → 找直连通道池要一条通道(有就复用) → 原请求原样发 → 上游响应原样回
  → 不探大小、不切片、不建面板、不进派发器
```

**区间下载（`bytes=lo-hi`，lo<hi）**：

```
总机(四类) → gate → 派发器 dispatch(ExternalDownloader)
  → 入口守卫: 面板无通道 → 通知通道池 ensure_channels
              (Range 已知, 不探大小; >4MB 建镜像+直连, ≤4MB 只直连) → 面板就绪
  → 从 Range 头得区间大小, 切初片 → n/m 调度 + 盯面板派发
  → 各片数据直接回下载器(不进 merge, 下载器自己拼)
```

### 6.4 带 Range（内部代理，如浏览器拖动）

```
总机(四类) → gate → 派发器 dispatch(InternalProxy)
  → 入口守卫: 面板无通道 → 通知通道池建齐 → 面板就绪
  → 区间大小已知 → n/m 调度 → 盯面板派发 → merge.feed 合并 → 回浏览器该区间
```

---

## 7. 分阶段实施

| 阶段 | 内容 | 交付判据 |
|---|---|---|
| ① 骨架 + 4MB 闭环 | ✅ 已落地：建 `download/`；gate 接总机；pool 首连接即探针；<4MB 池内闭环、不接派发器 | ✅ 中小文件按档、分片不泄露给派发器、MergeBody 字节序、全量 269 测试绿 |
| ② 派发器 + 通道前置 | ✅ 已落地：detector/timer/builder；带 Range 入口守卫；分来源；n/m 调度 + 二次切片；>4MB 建镜像通道、32 片进握持队列 | ✅ n/m 分支与二次切片单测、来源判定单测、逐片在途账、全量 273 测试绿 |
| ③ 切尾器 + 收尾 | ✅ 已落地：cutter 三规则；与 rebalance 合用一个切口；mirror / merge / direct_split 已归位 `download/`；direct_split 旧多段入口已删，只留 Tpl/fetch_segment | ✅ 抢占/对半切/shed 单测、冻结本拍跳过不永久剔除、全量 269 测试绿；实机大文件对比未做 |

每阶段单独编译 + 全量测试 + 部署验证，不跨阶段合并。

### 阶段①落地口径（2026-11-27）

- `switchboard::dispatch` 顶部调 `download::enter`：四类 + GET + 不带 Range 才进门；HEAD / 带 Range / 非四类一律走原链路，**回退行为不变**。
- `pool::acquire_small`：从 `crate::pool` 取一条直连 h2，发 `[0,10KB)` 探针（206），body 不丢弃。
  - `total ≤ 10KB`：探针即全量，转 200 直接交付，零额外往返。
  - `10KB < total < 4MB`：10KB 前缀作首段，剩余按 1/2/3/4/8/16 分档同通道多 stream 并发，`MergeBody::without_yield` 按字节序交付；缺口补发仍骑直连。
  - `total ≥ 4MB`、非 206、长度未知、区间不精确、任一段重试 3 次仍失败：头未发出，全部 `Ok(None)` 回原链路；不建镜像通道、不建面板、不进派发器。
- 阶段①原本**不改变** ≥4MB 和带 Range 的路径；阶段②已接过这两条，见下。

### 阶段②落地口径（2026-11-27）

- `gate::enter` 统一分岔：四类 GET，无 Range 先走阶段①池闭环（<4MB），池没接（≥4MB）取总长后切 32 片交派发器；带 Range 单字节探片（`bytes=a-a`）走 `pool::probe_direct` 单流直发（找直连池要通道、原请求原样发回，不切片不建面板），其余闭区间从 `bytes=lo-hi` 算长度交派发器，开区间/多区间回原链路。
- **前置建通道**：`ensure_panel` 并行建每家镜像 h2（`dial_tls_simple` → `h2_from_dialed` → `store_h2`，池 key 为镜像域名）+ 直连 h2；面板为空就回原链路，不把半就绪面板交给派发器。
- **分来源**：`source_of` 在 `mirror_request` 剥 UA 之前判定——有 `sec-fetch-*` = 内部代理（多片合并回一个 206）；CLI UA 或无浏览器元数据 = 外部下载器（按 ECT 挑一条通道整段直回 206，不进 merge）。
- **n/m 调度**：n=静止通道数，m=握持片数；m>n 取字节最大的前 n 片整片测速，m<n 按 `avg = 总字节 ÷ m` 从最大片二次切、剩余不足 avg 整片保留（无片长下限），m==n 一一对应。带 Range 只握 1 片，m=1 时 avg=len 切不出，整片派。起流失败或补发坑回握持队列，逐片 `LoadGuard::charge` 记账，快完成（<350ms）用下完耗时算速度样本补 ECT。
- **稳态窗口已对齐 §5.4**：`merge.rs` 段级采样改为首帧后 350ms 基线 + 150ms 窗口（500ms 落定），`MirrorLoad` EMA 注释同步；500ms 的体检/重分配时钟是另一回事，未动。
- 切尾器接线见下。

### 阶段③落地口径（2026-11-27）

- `cutter.rs` 三规则只读 `MergeBody::cut_views()` 段级快照：① 派出 2s 未收首帧或字节停滞 2s → 整段让出（抢占）；② 速度低于面板最优 1/4 且按自身速度剩余 ≥2s → 从当前进度切尾（shed，已缓冲字节不重下）；③ 比最优慢且剩余 ≥2×16KB → 最大段对半切，尾半交快通道。
- 切口统一走 `merge::cut(start, at)`：旧 `rebalance` 与切尾器共用这一个执行口，切下的尾进 `fill`。
- 驱动循环每拍 `cut → take_fill → held → n/m 重派`，同一段 1s 内不重复动刀；切尾日志打刀口与尾巴区间。
- 冻结通道改为**本拍跳过、下一拍恢复**（原阶段②实现会永久从 idle 剔除）；全冻结时仍放一条，避免请求吊死。
- 旧 `download/mirror.rs` 的 15%/85% 与 `rebalance` 继续服务原链路，不删除；文件已归位到 `download/`，`mitm` 保留同路径重导出，旧调用点不变；实机大文件对比未做。

### 收尾清理（2026-11-27）

- **UI 图片链校准整条链删除**：页面卡片、`app.js` 的 `runCal`、`/api/calibrate`、`calibrate_chains` 与报告状态全部移除。镜像好坏交给运行时 ECT 与注册表探测标红，不再手动排序。
- **routes.json 不再写镜像**：`encode_routes` 只写 `ips`（hosts 单行数组随节点落盘）；旧 `mirrors*` 段一律停读，镜像唯一来源是 `settings.workerMirrors` 注册表。`set_mirror_chain` 删除，`sync_custom_mirrors` 只对齐内存链、不再写盘。
- **老配置迁移保留**：routes.json 里已有的 `mirrors_big`/`mirrors_small`（含手改）启动时仍解析并收编进 `settings.workerMirrors`，之后以注册表为准；下一次正常落盘（退出 / IP 测速）会把旧镜像字段清掉。

---

## 8. 测试计划

| 层 | 用例 | 对应目标 |
|---|---|---|
| gate | 四类进门；小文件被拒；带/不带 Range 分岔正确 | G2 / §5.1 |
| pool | 探大小；<4MB 分片不给派发器、不产面板；>4MB 每镜像一通道 + 32 片 | G3 / G4 |
| dispatcher-前置 | 面板空时先通知通道池建齐再派；面板非空时直接用 | G5 / §5.2 |
| dispatcher-来源 | 外部下载器不进 merge；内部代理进 merge | G6 |
| dispatcher-n/m | m>n 取最大 n 片测速；m<n 按 avg 二次切片（最大起、不重复）；m==n 一一对应；初始 32 片 | §5.3 |
| detector/timer | 静止→有流→首字节；归零=下完(从首字节计时/不含爬坡/quick_done速度样本/转闲,不冻结不切尾)；流持续→350ms窗口→100ms刷新；有流Δbytes=0→冻结 | §5.4 |
| builder | 域名取 settings.workerMirrors(on&&!invalid)、系统 DNS、ALPN h2、仅 pool 调用、不读 routes.json | §5.5 |
| cutter | 抢占未收首字节段；最大段对半切；shed<1/4 慢通道；尾回派发 | G7 |
| merge | 字节序交付、缺口补发、慢段让尾（迁入回归） | §5.7 |
| 集成 | 不带R大/中/小 + 带R外部(冷面板) + 带R内部(冷面板) 五条端到端 | 全部 |
| 回归 | 现有全部测试零失败 | 全部 |

---

## 9. 风险与取舍

| 风险 | 说明 | 缓解 |
|---|---|---|
| 前置建通道失败 | 带 Range 冷面板时 ensure_channels 失败 → 派发器无法启动 | 明确超时 + 单流直连降级；不把半就绪面板交给派发器 |
| 二次切片边界 | "切不出为止"要定义下限，否则切出 1 字节碎片段 | 不设片长下限：按 avg 切，剩余不足 avg 就整片保留；单测覆盖 1 片、A<B、A≈avg 等边界 |
| m>n 只测速 n 片 | 其余 m−n 片握持期间若测速通道全卡住，会卡住 | 归零(下完)的通道立即转闲可接新片；有流但停滞按冻结检测兜底放行握持片 |
| 极快完成缺速度样本 | 快通道/小片 <350ms 就下完，拿不到 350ms 窗口的 `steady_bps` | 从首字节起算下完耗时（`done_ms`，不含爬坡）算速度，标 `quick_done` 供 ECT 挑家 |
| 来源判断 | 如何区分外部下载器 vs 内部代理需明确信号 | 由 gate 按入口/UA/请求上下文打标，单测覆盖 |
| 面板开销 | 每通道 detector+timer 采样 | 无锁快照读、100ms 刷新率限成本 |
| 切尾与 rebalance 双逻辑 | 两套切尾打架 | 已合并：切尾器与 rebalance 共用 `merge::cut`，1s 防抖 |
| 大改动跨核心链路 | 动 mirror/direct_split/merge 三个核心文件 | 三阶段隔离，每阶段单独测试部署 |

---

## 10. 已定决策（不再抛回确认）

1. **通道池是唯一通道来源**：镜像 + 直连通道都从池出；派发器不建通道。不带 Range 自动建，带 Range 由派发器启动前触发池建齐。
2. **4MB 硬边界**：<4MB 通道池自己闭环，分片只走直连、不给派发器；>4MB 切 32 片进派发器握持队列。
3. **派发器为 ECT 竞速而生**：面板就绪是启动硬前提，不处理"半就绪"；只做分来源 + n/m 调度 + 盯面板派发。
4. **带 Range 大小已知**：从 Range 头直接得区间长度，不探；入口守卫确保面板有通道。
5. **派发器分来源**：外部下载器不合并直接回；内部代理合并后回外界。
6. **n/m 调度**：n=静止通道数（镜像+直连）；m=手中未派片数。m>n 取最大前 n 片测速；m<n 按 avg 从最大片二次切片到切不出、再从次大片；m==n 一一对应。
7. **探测器时序**：静止→有流→首字节(爬坡单记 `ttfb_ms`)；**流数归零=片下完**（从首字节起算下完耗时、**不含爬坡**，必 <500ms；极快拿不到 350ms 窗口速度时用这个样本，标 `quick_done`；通道转闲可派新片；**无尾可切、不判冻结**）；流持续→350ms后150ms窗口算速→每100ms刷新；**有流但 Δbytes=0 才是冻结**（不派新片、切尾器切尾、不直接断连）。
8. **切尾器借参考项目**：抢占 / 对半切 / shed 1/4，与派发器合作。
9. **四类进门**：release / codeload / 视频 / 图片；小文件不进门不探大小。
10. **<4MB 分档**：一条直连通道多 stream，≤128K/256K/516K/1M/2M/4M；>4MB 建镜像通道 + 32 片。
11. **目录**：`src/server/mitm/download/`，内部拆文件。

---

## 附：与现状的差异清单

| 项 | 现状 | 目标 |
|---|---|---|
| 下载代码位置 | 散在 `mitm/` 四个文件 | 集中 `src/server/mitm/download/` |
| 通道所有权 | 镜像走 hyper 共享池、直连走 pool | 统一由 download 通道池供给（镜像+直连），池是唯一来源 |
| 带 Range 路径 | hyper 直通 + 校准期每家一片 | 直达派发器；大小已知；冷面板先通知池建齐 |
| 探测 | 单字节探测后丢弃 | 首连接即探针 body 保留；面板化检测 |
| <4MB | 进镜像兜底 | 通道池自闭环、分片不给派发器、不兜底 |
| >4MB 派发 | 15%/85% 两段、固定 16 片 | 32 片进派发器握持队列 + n/m 调度 + 二次切片 |
| 合并 | 所有下载都进 MergeBody | 仅内部代理进；外部下载器直接回 |
| 切尾 | `rebalance` 单点 | 独立切尾器（planner + shed）与派发器合作 |
