# 技术文档

面向要读这份代码的人：先看结构，再看数据流，最后看每张文件表。术语先查 [GLOSSARY.md](GLOSSARY.md)（每个机制词的大白话 + 全部边界数字与代码常量对齐）。

> 行号会随代码漂移，文档里的引用以文件与函数名为准。

---

## 1. 模块关系

```mermaid
flowchart LR
    subgraph 进程入口
        MAIN[main.rs]
    end
    subgraph 配置与桌面
        SET[settings.rs]
        LOG[logger.rs]
        WEB[webui.rs]
        DESK[desktop.rs]
        FSX[fsx.rs]
    end
    subgraph 代理服务
        SRV[server/mod.rs]
        PROTO[server/protocol.rs]
        UP[server/upstream.rs]
        ST[server/status.rs]
    end
    subgraph 解密与分流
        MITM[server/mitm/mod.rs]
        SWB[server/mitm/switchboard.rs]
        SHARD[server/mitm/shard_fetch.rs]
        DL[server/mitm/download/ 孤岛下载器]
        MIR[server/mitm/mirror_discover.rs]
        PC[server/mitm/page_cache.rs]
        ENTRY[server/mitm/entry.rs]
        DEF[server/mitm/defuse.rs]
        QUIET[server/mitm/quiet.rs]
        RM[server/mitm/redirect_memo.rs]
    end
    subgraph 选路与通道
        ROUTE[pool/route.rs]
        EDGES[pool/edges.rs]
        LEDGER[pool/ledger.rs]
        POOL[pool/mod.rs]
        SEEDS[pool/seeds.json]
    end
    subgraph 其他
        CA[certgen.rs]
        WIN[winsec.rs]
        UTIL[util.rs]
    end

    MAIN --> SET
    MAIN --> LOG
    MAIN --> CA
    MAIN --> SRV
    MAIN --> WEB
    MAIN --> DESK
    SRV --> ROUTE
    SRV --> UP
    SRV --> MITM
    MITM --> SWB
    MITM --> PC
    MITM --> DEF
    MITM --> QUIET
    MITM --> RM
    SWB --> SHARD
    SWB --> DL
    SWB --> MIR
    PC --> ENTRY
    UP --> POOL
    POOL --> EDGES
    POOL --> LEDGER
    POOL --> ROUTE
    POOL --> SEEDS
    SET --> WIN
    CA --> WIN
    WEB --> SET
    DESK --> SET
```

`util.rs` 是最底层（日志回调、毫秒时间、锁自愈），不依赖任何业务模块；`protocol.rs` 是两个子系统的公共类型（`BoxBody`、请求预算），让 `mitm` 与 `upstream` 不必互相引用实现。

## 2. 启动时序

```mermaid
sequenceDiagram
    autonumber
    participant U as 用户/系统
    participant M as main
    participant S as settings
    participant P as pool
    participant C as certgen
    participant R as server
    participant W as webui
    participant D as desktop

    U->>M: 启动（可选 -port/-webui/-tray/-headless）
    M->>M: 单实例判定（已有实例则 POST /api/show 唤窗口）
    M->>M: 切工作目录到 exe 目录，建 .cache
    M->>S: load() 读 settings.json
    M->>P: serial_load() 装 routes.json
    M->>C: load_or_generate() 载/建 CA（ACL 失败则禁用 MITM）
    M->>R: start_proxy_with() 绑定 127.0.0.1:7810
    M->>S: ensure_system_proxy()（开关全关时是 no-op）
    M->>W: 起工作台 127.0.0.1:7811
    alt -headless
        M->>M: park 住，不起窗口
    else 正常
        M->>D: run() 起 tao 窗口 + wry(WebView2) + 托盘
    end
    Note over M: 退出时：save_routes_now() → remove_system_proxy() → stop_proxy()
```

## 3. 一次请求怎么分流

```mermaid
flowchart TB
    A[客户端 CONNECT] --> B{命中 routes.json?}
    B -- 否 --> C{端口 443?}
    C -- 否 --> C1[502 拒绝]
    C -- 是 --> C2[透明隧道<br/>真名 + 系统 DNS<br/>bogon 过滤]
    B -- 是 --> D{MITM 开关?}
    D -- 关 --> E[CONNECT 隧道<br/>按路由表选 IP<br/>会话域串发 / 内容域 TCP 竞速]
    D -- 开 --> F[本地终结 TLS<br/>CA 签发叶子证书]
    F --> G[switchboard 按 URL 分诊]
    G -- 遥测埋点 --> G1[本地 204，零字节出网]
    G -- 页面/XHR 近路 --> H[page_cache 秒答]
    G -- 头像 302 记忆 --> H1[本地 302 秒答]
    G -- 发布资产/仓库zip<br/>GET 无 Range --> I1[转交孤岛下载器<br/>文件落保存目录<br/>忙/败回落直连]
    G -- 资产三域/媒体后缀<br/>GET 无 Range --> I[shard_fetch 分片拉取<br/>128KB 段并发·内存合并]
    G -- 其余 --> J[get_direct 直连<br/>风控页 gh_defuse 重试]
```

分诊的"谁去哪个科室"只写在 `server/mitm/switchboard.rs`；`mitm/mod.rs` 只管缓冲与响应善后（缓存失效、写路由）。这是刻意的分层。

**带 Range 的请求不进下载器、不进分片**——断点续传/分段拉取由请求方自己负责，总机原样直连。

## 4. 路由表是一张二部图

```mermaid
graph LR
    subgraph IP 节点
        N1["140.82.112.3<br/>sni=空 verify=github.com"]
        N2["185.199.108.154<br/>sni=空 verify=githubassets.com"]
        N3["20.205.243.165<br/>sni=空"]
    end
    subgraph 路由键
        H1["github.com"]
        H2["*.github.com"]
        H3["objects.githubusercontent.com<br/>content+big"]
        H4["api.github.com<br/>session"]
    end
    N1 --> H1
    N1 --> H2
    N2 --> H3
    N3 --> H3
    N1 --> H4
```

- 边 = 节点 `hosts` 列表里出现该键。**没有边就不能服务**，这是数据约束，不是运行时判断。
- `session` 键（`github.com`、`*.github.com`、`api.github.com`）走"固定同一 IP、不开第二条通道"。
- `content`/`big` 键可竞速、可切片、可挂镜像链。
- `direct` 键不进代理，直接进 PAC 的 DIRECT 名单。

边还带状态：`pool/edges.rs` 存 `(ip, 域名键) → 冷却到期时刻`，三档冷却（421/证书不匹配 4 小时、超时 120 秒、风控页 600 秒），风控冷却只能到期自愈。

## 5. 通道池与拨号

```mermaid
sequenceDiagram
    autonumber
    participant Q as 请求
    participant POOL as pool::get_or_build
    participant CH as 通道池（按 IP）
    participant D as dial/boring
    participant H2 as h2 连接

    Q->>POOL: 要一条能服务该域名的通道
    POOL->>CH: cached_h2（会话域只认自己的，内容域可借共享）
    alt 有可用通道
        CH-->>POOL: 返回通道（按 在途/上限 占用率挑最闲）
    else 无可用
        POOL->>D: 串发选 IP（会话域）或 TCP 竞速（内容域）
        D->>D: TCP 1.15s → TLS 1.35s → h2 SETTINGS 5s
        D->>H2: 建连成功
        H2->>CH: store_h2（同 IP 已有则丢弃新拨的）
        CH-->>POOL: 返回通道
    end
    POOL-->>Q: 通道
    Q->>H2: 开流（流窗 1MB / 连接窗 4MB）
    H2-->>Q: 响应
```

通道生命周期：

```mermaid
stateDiagram-v2
    [*] --> 拨号中
    拨号中 --> 在池: 握手成功
    拨号中 --> 死亡退避: TCP/TLS/h2 失败
    在池 --> 在途: 开流
    在途 --> 在池: 流结束（在途归零）
    在池 --> 焚毁: 闲置 10 秒
    在途 --> 焚毁: 连接断开
    在池 --> 暂缓: 判黑（60 秒后由真实流量复验）
    暂缓 --> 在池: 到期
    焚毁 --> [*]
```

关键约束：**每 IP 恒 1 条通道**（会话域与内容域都是 1）；候选 IP 全占时不开溢出通道，骑在满载通道上排队，由 h2 服务端配额兜。

## 6. 孤岛下载器：多镜像多线程落盘

不挂代理总机、不转发浏览器连接的独立下载器。三个入口汇到同一台机器：**UI 手输**（webui 表单）、**浏览器点击**（总机把无 Range 的发布资产转交）、**重试**。同一时刻全局只有一个下载任务在跑。

```mermaid
sequenceDiagram
    autonumber
    participant U as 触发（UI/浏览器转交）
    participant D as 下载器主循环
    participant M as 镜像+直连（每源 1 条 h2 连接）

    U->>D: start(url, 保存目录)
    D->>M: 每源建 1 条 h2 连接（工厂主连接），其上开探测流发 128KB Range 抢首帧
    M-->>D: 首响应源供出总大小（响应头里早已带着）
    Note over M: 首片=第一帧整帧记下即掐流，连接留着当工厂主连接
    D->>D: 总大小−首包 的剩余字节按来源数均分，直接指派（起跑，盲派）
    D->>M: 每源起步通道克隆主连接发送句柄，零等待开流
    loop 每 500ms 调度拍
        D->>D: 采样速度（账本游标差）
        D->>D: 修正：豁免线=全场最小 ect+0.8s，超线切到 pos+豁免线×速度
        D->>D: 扩容：循环切 ect 最大的通道对半，建流候选赢就在工厂连接上开流，补满 K
        D->>D: 静默回收：领段超宽限无首字节 → 段交回、通道移除
    end
    D->>D: 分片自检（首尾相接+总长吻合）→ 合并落盘
```

四条承重设计，改代码前先读：

1. **账本唯一真值**（download/ledger.rs）：段表按起点有序、首尾相接覆盖整个文件，每段记 `{起点, 终点, 游标, 持有者}`。段的区间与游标**全项目只此一份**——通道字典不存段状态，每帧向账本要边界、写多少进多少；切尾/扩容只是账本里改一个数，不碰文件、不碰通道，重叠/零洞无从产生。
2. **逐帧落盘三合一**（download/drive.rs）：帧到达 → 同步写分片 + 推账本游标 + 计数，中间无 await 间隙。**磁盘长度 == 账本游标恒成立**，这是全部断点续传与调度的地基。
3. **调度纯函数**（download/schedule.rs）：`plan_cuts`（min_ect+0.8 切尾）、`plan_dispatch`（三方派发）、`deal_spans`（起步均分）、`expand_min_remain`（扩容地板）不碰网不碰盘，全部单测钉死。
4. **三套停滞回收**，各管一段：**涓流**（有速度但极慢）→ min_ect 切尾削到极小份，尾交快通道；**吐过后卡死**（整拍 0 字节）→ 零速冻结，段交回、流句柄弃用；**从头沉默**（首字节迟迟不来）→ 静默回收，弃段+记失败，反复沉默的源自动封印。

通道层归池子：下载器的通道=池通道上的流——探路期 `pool::channel_for` 取通道（表内走竞速/串发，表外镜像走 `get_or_build_by_name`：memo 记忆直拨 + DoH 现取，真 SNI + 固定 h2），发请求走 `upstream::stream_on`（返回 `Response<BoxBody>`，底下是裸 h2 栈还是 hyper 对下载器不可见）。流错误上报池子摘通道，下轮重取（真死会重拨）；零速冻结只弃流不弃通道（连接健康）。Range 请求用绝对 URI（h2 的 :authority 从 URI 取）。memo 运行记忆（表外域名 → 候选 IP）落 routes.json `memo` 段，host 为键一行一 host。

派发是三方竞价，尾巴给谁由 ect（期望完成时间）决定：

| 候选 | ect 公式 | 赢了之后 |
| --- | --- | --- |
| 空闲通道 | 块÷速度 + 爬坡 | 直接指派 |
| 建流候选（源） | 块÷衰减后人均 + 爬坡 + 拨号（活连接记 0） | 当场在工厂连接上开流 |
| 忙碌通道（排队） | (块+在途)÷速度，爬坡记 0 | 不动作，尾巴留账本隐式排队 |

建流候选的源估速用**人均产出**（合计速度÷通道数）而非单通道最快——被服务端节流的源人均塌陷自动失宠；再按 本轮已建数 递减（人均÷(1+n)，第 2 条半价）——单源堆叠自然失宠、慢源边际价值反超，无硬上限。扩容切尾的闸门是 `剩余 > 全场最小可接受×2.4`，最小可接受 = `(有效拨号+爬坡)×速度`（工厂有活连接拨号记 0）——新流没产出先吃启动成本，尾巴不够付就不开。

修正不是每拍都瞎跑：**起跑闸门**（1.5s + min(全场最长实测首字节, 3s)）之内不修——爬坡期的速度是慢启动假象，慢启动通道的 ect 虚大，闸门防它被误切。没吐过首字节的通道没有速度样本，天然不参选——闸门靠静默回收兜底，僵尸通道活不过宽限期。

落盘与断点：每段一个 `{起点}.part` 追加写，断点=文件长度；**单任务内**通道死/切尾/冻结后新持有者从磁盘长度续传，一个字节不浪费；**跨任务不续**（新任务清空缓存目录，设计如此）。合并前先自检（首尾相接+总长吻合），不写半个坏文件。

浏览器侧交互由 `downloadPopup` 设置（默认开）决定：开=唤起托盘里的 GitPort 窗口切到下载页看实时进度；关=204 纯静默。下载器忙/启动失败时总机原路直连，浏览器下载照常。

## 7. 失败分级

```mermaid
flowchart LR
    F1[流失败] --> A1[重试同通道 / 换段]
    F2[通道判黑] --> A2[暂缓 60s<br/>不杀在途流<br/>到期由真实流量复验]
    F3[边失败<br/>421 / 证书 / 风控页] --> A3[边冷却<br/>4h / 120s / 600s<br/>风控只到期自愈]
    F4[IP 失败<br/>TCP / TLS / h2] --> A4[死亡退避<br/>所有 host 串发跳过]
```

四层的区别在于"影响面"：流影响一次请求，通道影响一条 IP 上的所有键，边影响某个 (IP, 域名) 组合，IP 影响全部域名。混用会出两种事故——把抖动当死亡（永久踢掉好 IP），或把风控当成功（并发把冷却洗掉）。

## 8. MITM 的 TLS 面

```mermaid
sequenceDiagram
    autonumber
    participant B as 浏览器
    participant MI as 本地 MITM
    participant CA as GitPort Root
    participant GH as GitHub（按路由表选 IP）

    B->>MI: CONNECT github.com:443
    MI->>MI: 检查是否受管域名（否则 fatal alert）
    MI->>CA: 按 SNI 取/签叶子证书（365 天，358 天重签）
    MI-->>B: 出示叶子证书链（ALPN h2, http/1.1）
    B->>MI: h2 请求
    MI->>GH: boring 握手（伪装 SNI + verify 锚点）→ h2 开流
    GH-->>MI: 响应
    MI->>MI: 分诊 / 纠错 / 缓存
    MI-->>B: 回写
```

- 只为受管域名签发；SNI 不在表内直接 `ALERT_FATAL`。
- 会话票据与缓存禁用（schannel 的恢复票据与本服务端互操作会报 bad record MAC）。
- `ca.key` 权限收紧失败 → 删私钥、禁用 MITM，不降级硬跑。

## 9. 系统写入与还原

```mermaid
flowchart TB
    A[打开分流接管] --> B{当前 AutoConfigURL 是谁的?}
    B -- 用户自己的 --> C[备份原值到 settings.json]
    B -- 上次自己写的残留 --> D[不备份，直接覆盖]
    C --> E[写 PAC + 置 WinINet 标志位]
    D --> E
    E --> F[git: 备份 http.proxy/https.proxy<br/>写 6 个域的 sslCAInfo]
    F --> G[关闭开关 / 退出程序]
    G --> H{当前值 == 我们写的?}
    H -- 是 --> I[有备份则还原，无备份则 unset]
    H -- 否 --> J[不动（别家中途接管了）]
```

三条判定缺一不可：认出自己的（`lastPAC` 精确比较）、放过别人的（当前值不是自己写的就不动）、有备份优先还原。git 侧同理，只写 URL 作用域的键，不碰全局 `sslVerify`。

## 10. 目录结构与各文件职责

```
gitport-github/
├─ Cargo.toml              依赖与 release profile（fat LTO、strip）
├─ build.rs                Windows 资源（图标、版本信息）
├─ .cargo/config.toml      BoringSSL 构建约定（clang-cl / Ninja / nasm / 工具集路径）
├─ assets/
│   ├─ app.rc              资源脚本
│   └─ icon.ico            托盘与窗口图标
├─ tools/                  排障脚本（缓存检查、托盘标签修复），非基准测试
├─ docs/
│   ├─ ARCHITECTURE.md     本文件
│   ├─ GLOSSARY.md         术语速查（机制词大白话 + 边界数字对齐代码常量）
│   └─ CACHE.md            页面缓存的键/目录与历史教训
└─ src/
   ├─ main.rs              启动顺序、命令行参数、退出钩子
   ├─ config.rs            端口与全部超时/阈值常量、内容域域名表
   ├─ certgen.rs           本地 CA：生成/加载、叶子签发、装当前用户根
   ├─ settings.rs          开关持久化、PAC 接管/还原、git 接管/还原、自启、镜像注册表、下载偏好
   ├─ webui.rs             工作台：静态页、状态/日志接口、PAC 生成、开关接口、下载接口
   ├─ desktop.rs           tao 窗口 + wry(WebView2) + 托盘、单实例 mutex、下载弹窗事件
   ├─ logger.rs            环形日志（2000 条）+ crash.log / tray.log
   ├─ fsx.rs               原子写盘（临时文件 + rename）
   ├─ winsec.rs            ca.key / settings.json 的 DACL 收紧
   ├─ util.rs              LogFn、now_ms、锁中毒自愈
   ├─ pool/
   │   ├─ route.rs         二部图装载与键匹配、PAC 名单、master_route 分诊
   │   ├─ edges.rs         边状态机：(ip,键) 冷却
   │   ├─ ledger.rs        h2 通道账本：池按 IP 记账、门房挑最闲、闲置焚毁
   │   ├─ mod.rs           取通道入口 get_or_build、串发/竞速、死亡退避
   │   └─ seeds.json       内嵌最小路由表（只做首启引导与补边）
   ├─ server/
   │   ├─ mod.rs           监听、CONNECT 分流、明文 HTTP、bogon 过滤、隧道
   │   ├─ protocol.rs      BoxBody/Incoming 类型与请求预算
   │   ├─ upstream.rs      h2 通道：池、配额、选路、请求/响应
   │   ├─ status.rs        30s 通道账本（在途/上限、暂缓剩余）
   │   └─ mitm/
   │       ├─ mod.rs           MITM 主流程：缓冲、善后、缓存失效、写路由
   │       ├─ switchboard.rs   URL 级分诊（唯一政策点）：近路/分片/转交/直连
   │       ├─ shard_fetch.rs   通用分片拉取器：128KB 段并发拉资产/媒体，内存合并
   │       ├─ mirror_discover.rs 镜像用法模板探测 + fill_template（下载器共用）
   │       ├─ entry.rs         页面缓存磁盘条目编解码（4B 头长 + json 头 + 体）
   │       ├─ page_cache.rs    页面缓存：骨架落盘 7 天 + 数据内存 15 分钟
   │       ├─ defuse.rs        风控页识别（403 restricted / 400 Whoa）与换 IP
   │       ├─ redirect_memo.rs 头像 302 记忆（6 小时 TTL）
   │       ├─ quiet.rs         日志降噪（同 host 只留首条 / 按分钟聚合）
   │       └─ download/        孤岛下载器（见第 6 节）
   │           ├─ mod.rs       任务生命周期 + 主循环 + tick 编排 + 面板状态
   │           ├─ channel.rs   通道字典：连接、代次、速度采样、失败计数
   │           ├─ drive.rs     唤醒泵：建连/发请求/读帧 + 帧落地（写盘+推账本）
   │           ├─ ledger.rs    段账本：唯一调度真值（起点/终点/游标/持有者）
   │           ├─ schedule.rs  调度纯函数：水位切尾/三方派发/起步均分/扩容地板
   │           ├─ probe.rs     并发探测：抢首帧拿总大小，连接用完即弃
   │           ├─ cache.rs     分片文件：{起点}.part 追加写/截断/自检/合并
   │           └─ merge.rs     分片拼装纯工具（校验无缺口无重叠）
   └─ tests/               对齐各模块的单元与集成测试
```

## 11. 建议的读码顺序

1. `main.rs` → `config.rs`：先知道进程起来了什么、有哪些硬阈值。
2. `pool/route.rs` → `pool/mod.rs` → `server/upstream.rs`：路由图怎么变成一条连接。
3. `server/mod.rs`：CONNECT 的四条出口。
4. `server/mitm/mod.rs` → `switchboard.rs`：解密后按 URL 分诊。
5. `shard_fetch.rs`（浏览器侧资产加速）→ `download/mod.rs`（孤岛下载器）：两条加速管线的主入口。
6. `settings.rs`：系统写入与还原的判定（这里出错最容易被用户察觉）。
7. `certgen.rs` + `winsec.rs`：安全边界。

## 12. 改代码前必须知道的不变量

1. 每 IP 恒 1 条通道；会话域固定同一 IP、不开第二条。
2. 通道闲置 10 秒焚毁——这是替代探活的机制，不要加回探活。
3. 段合并只按偏移校验，不按内容；任何"镜像内容可信"的假设都不成立。
4. 下载器对镜像的请求必须现造新头（Host+UA），不带 Cookie/Authorization——账号凭据不外流。
5. 系统写入必须能认出"是不是自己写的"，否则还原会改坏用户配置。
6. CA 只为受管域名签发；ACL 收紧失败必须禁用 MITM。
7. 代理只绑 `127.0.0.1`；非受管域名只放行 443。
8. 风控冷却只能到期自愈，不能 `clear()`。
9. 页面缓存键含会话身份，跨账号串页是硬伤；仓库页 html 永不缓存且零转换直出（三次白屏教训，见 CACHE.md）。
10. 下载器的段状态只存账本一份：通道不存区间与游标，磁盘长度==账本游标恒成立——切尾/扩容只改账本，碰文件即回归重叠/零洞。
11. 下载器修正不读爬坡期的速度：起跑闸门期内不修；无实测速度的通道不参选、不被切——用假速度调度等于瞎修。
12. 浏览器转交只认无 Range 的发布资产；下载器忙/启动失败必须回落直连，不能让浏览器下载失败。

## 13. 改动影响面

| 想改 | 牵动 | 容易漏 |
| --- | --- | --- |
| 路由语义 | `pool/route.rs`、`routes.json` 兼容、PAC 名单 | `HostMeta`/`IpNode` 回写格式 |
| 通道池 | `config.rs` 常量、`pool/mod.rs`、`status.rs` | 常量是架构不是旋钮 |
| 下载器调度 | `download/schedule.rs`、`mod.rs`（切尾/扩容/回收） | 账本不变量破坏=重叠/零洞；面板生命周期规则 B |
| 总机转交 | `switchboard.rs` 的 `dl_takes` 名单 | 下载器忙必须回落直连；带 Range 不得误入 |
| 缓存 | `page_cache.rs` 键与目录、清盘阈值 | 键含会话身份，跨账号串页是硬伤；禁止回加"html 缓存/引用冻结"（白屏教训，见 CACHE.md） |
| 系统写入 | `settings.rs` 备份/还原判定 | "只还原自己写的"不能松 |
| CA | `certgen.rs` 签发范围、`winsec.rs` ACL | ACL 失败必须禁用 MITM |
