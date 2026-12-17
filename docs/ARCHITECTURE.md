# 技术文档

面向要读这份代码的人：先看结构，再看数据流，最后看每张文件表。术语先查 [GLOSSARY.md](GLOSSARY.md)（每个机制词的大白话 + 全部边界数字与代码常量对齐），缓存细节见 [CACHE.md](CACHE.md)。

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
        UP[server/upstream.rs]
    end
    subgraph 解密与分流
        MITM[server/mitm/mod.rs]
        SWB[server/mitm/switchboard.rs]
        CACHE[server/mitm/cache/ 取·存·管·拉]
        DL[server/mitm/download/ 孤岛下载器]
        MIR[server/mitm/mirror_discover.rs]
        DEF[server/mitm/defuse.rs]
        QUIET[server/mitm/quiet.rs]
    end
    subgraph 选路与通道
        ROUTE[pool/route.rs]
        LEDGER[pool/ledger.rs]
        POOL[pool/mod.rs]
        ROBOT[robot/ 拨号·解析·测速]
        SEEDS[routes.json 随包发布]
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
    MITM --> DEF
    MITM --> QUIET
    SWB --> CACHE
    SWB --> DL
    UP --> POOL
    POOL --> LEDGER
    POOL --> ROUTE
    POOL --> ROBOT
    POOL --> SEEDS
    SET --> WIN
    CA --> WIN
    WEB --> SET
    DESK --> SET
```

`util.rs` 是最底层（日志回调、毫秒时间、锁自愈、稳定哈希），不依赖任何业务模块；`upstream.rs` 除 h2/h1 开流原语外还承载全仓共用的体类型与请求预算（`BoxBody`/`Incoming`/`empty_body`/`full_body`/`REQUEST_BUDGET`）。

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

    U->>M: 启动（可选 -port/-webui/-tray/-headless/-nopac）
    M->>M: 单实例判定（已有实例则 POST /api/show 唤窗口；界面已死等其让锁后接管）
    M->>M: 切工作目录到 exe 目录，建 .cache
    M->>S: load() 读 settings.json（坏值单字段回退；读失败本会话拒绝写入）
    M->>P: serial_load() 装 routes.json
    M->>C: load_or_generate() 载/建 CA（ACL 失败则禁用 MITM）
    M->>R: cache::init(.cache) 登记缓存根目录（零 spawn）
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

启动打一行分段耗时（配置 / 路由表 / CA / 代理）落 `.cache/tray.log`，排障用。主线程 panic 有护栏：catch_unwind 补一次系统代理还原再退出（PAC 死端口会整机断网）。

## 3. 一次请求怎么分流

```mermaid
flowchart TB
    A[客户端 CONNECT] --> B{命中 routes.json?}
    B -- 否 --> C{端口 443?}
    C -- 否 --> C1[502 拒绝]
    C -- 是 --> C2[透明隧道<br/>真名 + 系统 DNS<br/>bogon 过滤]
    B -- 是 --> D{MITM 开关?}
    D -- 关 --> E[CONNECT 隧道<br/>按路由表选 IP<br/>竞速域 TCP 竞速 / 其余串发]
    D -- 开 --> F[本地终结 TLS<br/>CA 按受管域现签叶子证书]
    F --> G[switchboard 按 URL 分诊]
    G -- 遥测埋点 --> G1[本地 204，零字节出网]
    G -- 发布资产/仓库zip<br/>GET 无 Range --> I1[转交孤岛下载器<br/>文件落保存目录<br/>忙/败回落直连]
    G -- GET 无 Range 无 no-cache<br/>且过行限定 --> H[cache::take 取<br/>URL 表命中 store / 随请求 direct / 表外分片 shard]
    G -- pixiv 图片/资产<br/>GET 无 Range --> K[通用分片<br/>直调 fetch.rs 拉整包<br/>不查库存不落盘]
    G -- 其余 --> J[get_direct 直连<br/>421 换线 / 风控页 gh_defuse 换 IP]
```

分诊的"谁去哪个科室"只写在 `server/mitm/switchboard.rs`（遥测/下载转交/缓存门/通用分片/直连），查的是 `settings.json` 的 intentTable 四键表（拦截/下载/缓存/通用分片，由 `intent.rs` 读回并按代际重建缓存；缺键/坏值回代码默认表）；缓存内部的取/存/管/拉在 `server/mitm/cache/`（总机只调 `cache::take::get` 一句）。缓存门的行限定（github.com 要恰好 `/`、viewscreen 要资产后缀、其余行全域）也判在总机——注定不缓存的请求直接去直连，不进缓存绕一圈。

**通用分片**（`intent.rs` 表项：`*.pximg.net/*`、`www.pixiv.net`/`embed.pixiv.net` 的图片与资产后缀）由总机直接调 `cache/fetch.rs` 拉整包回出去——不查库存、不登记在途、不落盘，走的是和缓存内表外媒体同一台分片拉取器，只是不进缓存那道门。这一支不盖库存承接标记，出口不写 no-store，浏览器按上游策略缓存。

**带 Range 的请求不进下载器、不进分片**——断点续传/分段拉取由请求方自己负责，总机原样直连。

**响应出口统一加工**（mitm/mod.rs `write_upstream`）：写诊断头 `x-gitport-route`（store/direct/dlhandoff/shard/stream/telemetry）与 `x-gitport-upstream`（实际命中 IP）；库存覆盖的域（`store::kind` 命中的七族）强制 `Cache-Control: no-store`——浏览器缓存让位代理库存（本机回环毫秒级，重复不再回源），其余域（pixiv 等无库存承接的受管域）透传上游自己的缓存策略。

## 4. 路由表是一张二部图

```mermaid
graph LR
    subgraph IP 节点
        N1["140.82.112.3"]
        N2["185.199.108.154"]
        N3["20.205.243.165"]
    end
    subgraph 路由键
        H1["github.com"]
        H2["*.github.com"]
        H3["objects.githubusercontent.com"]
        H4["api.github.com"]
    end
    N1 --> H1
    N1 --> H2
    N2 --> H3
    N3 --> H3
    N1 --> H4
```

- 边 = 节点 `hosts` 列表里出现该键。**没有边就不能服务**，这是数据约束，不是运行时判断。
- routes.json 只记 `ips`（节点实测数据：IP、hosts、实测延迟、ECH 钥匙铺域名）+ `content` 名单 + `memo`（表外域名运行记忆）；路由行由节点 hosts 并集自动派生，session 不再手记。
- content 名单内 + 6 个硬编码下载域 = **竞速**（全部候选一 IP 一腿并发、首胜即收、硬窗 8s）；其余 = **串发**（游标起步逐个试，成功驻留 settings.last_ip、失败前移，试完全灭才报错）。
- 无内置种子：磁盘 `routes.json` 随 exe 一起打包发布，是唯一数据源。读不到/坏损时以空表启动且不写盘，绝不抹掉磁盘旧表；表由发布包提供，程序不联网重建。

## 5. 通道池与拨号

```mermaid
sequenceDiagram
    autonumber
    participant Q as 请求
    participant POOL as pool::get_or_build
    participant CH as 通道池（按 IP）
    participant D as robot 拨号
    participant H2 as h2 连接

    Q->>POOL: 要一条能服务该域名的通道
    POOL->>CH: cached_h2_in（按占用率挑最闲）
    alt 有可用通道
        CH-->>POOL: 返回通道（未顶并发上限者优先）
    else 无可用
        POOL->>D: 竞速（内容/下载域）或串发（其余），建造锁去重
        D->>D: TCP 1.15s → TLS 1.35s → h2 SETTINGS 5s
        D->>H2: 建连成功，h2 窗口顶格
        H2->>CH: store_h2（同 IP 已有则丢弃新拨的）
        CH-->>POOL: 返回通道
    end
    POOL-->>Q: 通道
    Q->>H2: 开流（h2 配额等待不占在途槽；流真正建出才计数）
    H2-->>Q: 响应
```

通道生命周期：

```mermaid
stateDiagram-v2
    [*] --> 拨号中
    拨号中 --> 在池: 握手成功（同 IP 已有则后到当场关闭）
    拨号中 --> [*]: 失败（游标前移，下个候选/下个请求再试）
    在池 --> 在途: 开流（流随 body 生命周期计数）
    在途 --> 在池: 流结束（在途归零）
    在池 --> 焚毁: 闲置 20 秒（在途为零才计时）
    在途 --> 焚毁: 连接断开（驱动按 id 自摘）
    竞速落败腿 --> [*]: 收到 close 信号立刻断开
    焚毁 --> [*]
```

关键约束：**每 IP 恒 1 条通道**（竞速域与会话域都是 1）；候选 IP 全占时不开第二条，后到连接当场作废、骑在现有通道上排队，由 h2 服务端配额兜。421 = 该 IP 不服务此域名：摘通道换下一条重试一次。失败不建时间冷却——游标前移已自动换下一个候选，误伤好 IP 的代价比浪费一次拨号大。

## 6. 孤岛下载器：多镜像多线程落盘

不挂代理总机、不转发浏览器连接的独立下载器。两个入口汇到同一台机器：**UI 手输**（webui 表单）与**浏览器点击**（总机把无 Range 的发布资产转交）。同一时刻全局只有一个下载任务在跑；codeload 压缩包不认 Range，走**首包胜出**（多源普通 GET、首帧先到者赢、赢家一条流写到底、断流整条重来），其余 release 资产走**分段下载**：

```mermaid
sequenceDiagram
    autonumber
    participant U as 触发（UI/浏览器转交）
    participant D as 下载器主循环
    participant M as 镜像+直连（每源 1 条池连接）

    U->>D: start(url, 保存目录)
    D->>D: 直连跟跳到最终地址（release → release-assets，至多 6 跳）
    D->>M: 每源在池通道上开探测流发 128KB Range 抢首帧
    M-->>D: 首响应源供出总大小（响应头里早已带着）
    Note over M: 首片=第一数据帧整帧记下即掐流，连接留池供起步开流
    D->>D: 剩余字节按活源数均分盲派（起步不看线程数）
    D->>M: 起步通道克隆池连接发送句柄，零等待开流
    loop 每 500ms 调度拍
        D->>D: 起跑闸门（1.5s+min(最长TTFB,3s)）过线后修正切尾一次：超全场最小 ect 者切到对齐线
        D->>D: 修正落定 1s 后扩容：剩余÷速度最大者挨刀（剩余>全场最小地板×2.0），两路派发补满 K
        D->>D: 派发兜底：无主尾巴按 ect 两路派（排队=留账本 / 开新流=池连接现开）
        D->>D: 静默回收：领段超宽限无首字节 → 段交回、源记失败（5 次封印）
    end
    D->>D: 分片自检（首尾相接+总长吻合）→ 合并落盘 → 清分片缓存
```

四条承重设计，改代码前先读：

1. **账本唯一真值**（download/ledger.rs）：段表按起点有序、首尾相接覆盖整个文件，每段记 `{起点, 终点, 游标, 持有者}`。段的区间与游标**全项目只此一份**——流字典不存段状态，每帧向账本要边界、写多少进多少；切尾/扩容只是账本里改一个数，不碰文件、不碰连接，重叠/零洞无从产生。
2. **逐帧落盘三合一**（download/drive.rs）：帧到达 → 同步写分片 + 推账本游标 + 计数，中间无 await 间隙。**磁盘长度 == 账本游标恒成立**，这是全部断点续传与调度的地基。代次不符的旧段帧直接丢弃，绝不写进新段。
3. **调度纯函数**（download/schedule.rs）：`plan_cuts`（对齐全场最小 ect）、`plan_dispatch`（两路派发）、`deal_spans`（起步均分）、`expand_min_remain`（扩容地板）不碰网不碰盘，全部单测钉死。
4. **三套停滞回收 + 僵尸判定**，各管一段：**从头沉默**（首字节迟迟不来）→ 静默回收（宽限 = max(2s, 2×该源实测爬坡)），弃段+源记失败，累计 5 次封印（吐过字节即清零恢复）；**吐过后卡死**（连续 3 拍 1.5s 零字节）→ 零速冻结，余量原样退回账本重派（连接不动）；**零字节僵尸**（重连 2 次仍无首字节且握段超 4s）→ 弃段退出。

连接层归池子：下载器的连接=池通道上的流——探路期 `pool::channel_for` 取通道（表内走竞速/串发，表外镜像走 `dial_by_name`：memo 记忆直拨 + DoH 现取，真 SNI + 固定 h2），发请求走 `upstream::stream_on`。流错误只弃这条流、不摘池连接（同源其他流照用；连接真断池子自摘，下轮重取即重拨）。零速冻结只弃流不弃连接（连接健康）。memo 运行记忆（表外域名 → 候选 IP）落 routes.json `memo` 段。

派发是两路竞价，尾巴给谁由 ect（=(在途+待派)÷速度+爬坡）决定：

| 候选 | ect 公式 | 赢了之后 |
| --- | --- | --- |
| 排队（在传流） | (块+在途)÷实测速度 + 爬坡 | 不动作，尾巴留账本隐式排队，跑完的同一唤醒里自然接走 |
| 开新流（源） | 块÷人均估速÷(1+本轮已建数) + 爬坡 | 当场在池连接上开流；开流零拨号成本 |

建流候选的源估速用**人均产出**（合计速度÷有样本流数）而非单通道最快——被服务端节流的源人均塌陷自动失宠；再按 本轮已建数 递减——单源堆叠自然失宠、慢源边际价值反超。扩容闸门是 `剩余 > 全场最小地板×2.0`（地板=爬坡×速度，全场取最小）——新流没产出先吃爬坡成本，尾巴不够付就不开；切量按对齐全场最小 ect 的公式，不机械对半。

修正不是每拍都瞎跑：**起跑闸门**（1.5s + min(全场最长实测首字节, 3s)）之内不修——爬坡期的速度是慢启动假象；且整个任务**只修这一次**（反复切是碎段循环的源头）。没吐过首字节的通道没有速度样本，天然不参选——闸门靠静默回收兜底，僵尸通道活不过宽限期。扩容还要等修正落定 1s 后才开，让切尾派发先稳定成一拍样本再决策。

落盘与断点：每段一个 `{起点}.part` 追加写（`.cache/tmp/`），断点=文件长度；**单任务内**通道死/切尾/冻结后新持有者从磁盘长度续传，一个字节不浪费；**跨任务不续**（新任务清空缓存目录，设计如此）。合并前先自检（首尾相接+总长吻合），不写半个坏文件。

保存路径同名自动加 ` (n)` 后缀，绝不静默覆盖用户已有文件；codeload 的文件名优先用 Content-Disposition（URL 末段是分支名）。浏览器侧交互由 `downloadPopup`（默认开）与 `downloadDoneHideWindow` 决定：转交弹窗切下载页 / 完成后自动收窗；下载器忙/启动失败时总机原路直连，浏览器下载照常。

## 7. 失败分级

```mermaid
flowchart LR
    F1[流失败] --> A1[重试同通道 / 换段]
    F2[黑洞判黑<br/>响应头后 30s 零数据] --> A2[只记日志<br/>不杀在途请求<br/>连接照常按闲置焚毁]
    F3[IP 失败<br/>TCP / TLS / h2 / 421 / 风控页] --> A3[游标前移<br/>下个候选/下个请求照试<br/>不做 IP 级退避]
```

两层的区别在于"影响面"：流影响一次请求，通道影响一条 IP 上的所有键。IP 级失败一律不做退避——游标前移已自动换下一个候选，误伤好 IP 的代价比浪费一次拨号大；421 与风控页也按失败处理，换 IP 重试，原因在日志可见。

## 8. MITM 的 TLS 面

```mermaid
sequenceDiagram
    autonumber
    participant B as 浏览器
    participant MI as 本地 MITM
    participant CA as GitPort Root
    participant GH as GitHub（按路由表选 IP）

    B->>MI: CONNECT github.com:443
    MI->>MI: 受管域才终结（否则透传隧道）
    MI->>CA: 按 SNI 取/签叶子证书（365 天，358 天重签，512 张缓存）
    MI-->>B: 出示叶子证书链（ALPN h2, http/1.1）
    B->>MI: h2/h1 请求
    MI->>GH: boring 拨号（无 SNI，不校验证书）→ h2 开流
    GH-->>MI: 响应
    MI->>MI: 分诊 / 纠错 / 缓存
    MI-->>B: 回写（诊断头；库存域加 no-store）
```

- 只为受管域名签发；SNI 不在表内或无 SNI 直接 `ALERT_FATAL`。
- 服务端禁会话票据与缓存（schannel 的恢复票据与本服务端互操作会报 bad record MAC）。
- `ca.key` 权限收紧失败 → 删私钥、禁用 MITM，不降级硬跑。
- 请求体缓冲上限 1MB：git 智能协议 POST 与声明超限直接转流式，缓冲超限也转（体首段前置续传）；流式响应头预算 1800s。
- 上游请求重写：按 settings.json 压缩能力表申请编码——查到 br/gzip/none 就按标记申请（与客户端解压能力取交集），查不到全发 br,gzip、拿到真实响应时观察 content-encoding 自动记表（总机不主动探测）；纯 CDN 域（githubassets/github.io）剥 Cookie/Authorization。

## 9. 系统写入与还原

```mermaid
flowchart TB
    A[打开分流接管] --> B{当前 AutoConfigURL 是谁的?}
    B -- 用户自己的 --> C[备份原值到 settings.json]
    B -- 上次自己写的残留 --> D[不备份，直接覆盖]
    C --> E[写 PAC + 置 WinINET 连接级标志位<br/>镜像值写 AutoConfigURL]
    D --> E
    E --> F[git: 备份 http.proxy/https.proxy<br/>写 6 个 GitHub 域的 sslCAInfo]
    F --> G[关闭开关 / 退出程序]
    G --> H{当前值 == 我们写的?}
    H -- 是 --> I[有备份则还原，无备份则 unset]
    H -- 否 --> J[不动（别家中途接管了）]
```

三条判定缺一不可：认出自己的（`last_pac` 精确比较）、放过别人的（当前值不是自己写的就不动）、有备份优先还原。git 侧同理，只写 `http.proxy`/`https.proxy` 与 6 个 URL 作用域的 `sslCAInfo` 键，不碰全局 `sslVerify`。git 配置不走 git.exe 子进程（会崩 0xc0000142），直接解析编辑 `~/.gitconfig`；整份非 UTF-8（GBK）时按字节清残留。

## 10. 目录结构与各文件职责

```
gitport-github/
├─ Cargo.toml              依赖与 release profile（fat LTO、strip）
├─ build.rs                Windows 资源（图标、版本信息）
├─ .cargo/config.toml      BoringSSL 构建约定（clang-cl / Ninja / nasm / 工具集路径）
├─ assets/
│   ├─ app.rc              资源脚本
│   └─ icon.ico            托盘与窗口图标
├─ tools/                  排障脚本，非基准测试
├─ docs/
│   ├─ ARCHITECTURE.md     本文件
│   ├─ GLOSSARY.md         术语速查（机制词大白话 + 边界数字对齐代码常量）
│   └─ CACHE.md            缓存体系全解（库存/保鲜/清扫/历史教训/日志判读）
└─ src/
   ├─ main.rs              启动顺序、命令行参数、退出钩子、panic 护栏
   ├─ config.rs            端口与全部超时/阈值常量
   ├─ certgen.rs           本地 CA：生成/加载、叶子现签（365d/358d 重签/512 张）、装当前用户根
   ├─ settings.rs          开关持久化、PAC 接管/还原、git 接管/还原（直编 .gitconfig）、自启、镜像注册表、下载偏好
   ├─ webui.rs             工作台：静态页、状态/日志/开关/下载/测速接口、PAC 生成
   ├─ desktop.rs           tao 窗口 + wry(WebView2) + 托盘、单实例 mutex、下载弹窗/收窗事件
   ├─ logger.rs            环形日志（2000 条，seq 增量拉取）+ crash.log / tray.log、任务护栏
   ├─ fsx.rs               原子写盘（唯一名 .tmp + fsync + rename）
   ├─ winsec.rs            ca.key / settings.json / 缓存目录的 DACL 收紧（原生 API 零子进程）
   ├─ util.rs              LogFn、now_ms、锁中毒自愈、稳定哈希（缓存键）
   ├─ pool/
   │   ├─ route.rs         二部图装载与键匹配、PAC 名单、拨号候选展开、延迟直写
   │   ├─ ledger.rs        h2 通道账本：池按 IP 记账、门房挑最闲、闲置焚毁驱动
   │   ├─ mod.rs           取通道入口 get_or_build/channel_for、建造锁、失败上报、memo 簿记
   │   └─ route_store.rs   routes.json 装载/落盘；坏表时空表启动不写盘
   ├─ robot/
   │   ├─ mod.rs           拨号机器人：竞速（8s 硬窗）/圈式串发（游标）、h2 通道诞生、by-name（memo+DoH）
   │   ├─ hands.rs         握手执行器：无 SNI/真 SNI/ECH 双信封/h1、拨号闸、会话恢复缓存
   │   ├─ resolve.rs       点名解析：系统 DNS+三家 DoH 四路并发、bogon 过滤、ECH 钥匙（30min 缓存）
   │   └─ probe.rs         IP 串发测速：建连耗时即延迟，落盘 routes.json 并清游标
   ├─ server/
   │   ├─ mod.rs           监听（256 并发闸）、CONNECT 分流（bogon/非受管 443）、明文 HTTP、握手分片、隧道
   │   ├─ upstream.rs      h2/h1 开流原语、Range 构造、按能力表申请压缩+观察记表、凭据剥除、BoxBody/预算
   │   └─ mitm/
   │       ├─ mod.rs           MITM 主体：TLS 终结、请求整形、体缓冲/转流式、响应出口加工（no-store+诊断头）
   │       ├─ switchboard.rs   URL 级分诊（唯一政策点）：遥测/下载转交/缓存门（含行限定）/通用分片/直连
   │       ├─ cache/           缓存层（见 CACHE.md）：总机只调 take::get 一句
   │       │   ├─ mod.rs       封面：缓存实例（根目录）、URL 表、资格表、缓存门准入
   │       │   ├─ take.rs      取：查表命中交回（过期当场唤起续期/删除），未命中按拉法叫存
   │       │   ├─ store.rs     存：库存夹层、在途合并、续期（问 GitHub）、随请求落盘、响应构造器
   │       │   ├─ manage.rs    管：节流清扫（距上次超 10 分钟）+ 超量淘汰入口，无常驻任务
   │       │   ├─ fetch.rs     分片拉取器：128KB 段并发拉整包，纯拉取不认识缓存
   │       │   └─ entry.rs     条目编解码（4B 头长 + json 头 + 体）
   │       ├─ mirror_discover.rs 镜像用法模板探测 + fill_template（下载器共用）
   │       ├─ defuse.rs        风控页识别（403 restricted / 400 Whoa）与换 IP 重试（≤24 次）
   │       ├─ quiet.rs         日志降噪（同 host 只留首条 / 复用按分钟聚合）
   │       └─ download/        孤岛下载器（见第 6 节）
   │           ├─ mod.rs       任务生命周期 + 主循环 + tick 编排 + 面板状态
   │           ├─ channel.rs   流字典：来源工厂、代次、稳态测速、条目清账
   │           ├─ drive.rs     唤醒泵：建连/发请求/读帧 + 帧落地（写盘+推账本）+ 僵尸判定
   │           ├─ ledger.rs    段账本：唯一调度真值（起点/终点/游标/持有者）
   │           ├─ schedule.rs  调度纯函数：对齐切尾/两路派发/起步均分/扩容地板
   │           ├─ probe.rs     并发探测：抢首帧拿总大小，探测流完即弃
   │           ├─ first_win.rs 首包胜出：codeload 专用，赢家一条流写到底
   │           └─ cache.rs     分片文件：{起点}.part 追加写/截断/自检/合并
   └─ tests/               对齐各模块的单元与集成测试
```

## 11. 建议的读码顺序

1. `main.rs` → `config.rs`：先知道进程起来了什么、有哪些硬阈值。
2. `pool/route.rs` → `pool/mod.rs` → `robot/mod.rs`：路由图怎么变成一条连接。
3. `server/mod.rs`：CONNECT 的四条出口（遥测/转交/缓存/直连都在 `switchboard.rs`）。
4. `server/mitm/mod.rs` → `switchboard.rs`：解密后按 URL 分诊。
5. `cache/fetch.rs`（浏览器侧资产加速）→ `download/mod.rs`（孤岛下载器）：两条加速管线的主入口。
6. `settings.rs`：系统写入与还原的判定（这里出错最容易被用户察觉）。
7. `certgen.rs` + `winsec.rs`：安全边界。

## 12. 改代码前必须知道的不变量

1. 每 IP 恒 1 条通道；后到连接当场作废骑现成的。
2. 通道闲置 20 秒焚毁——这是替代探活的机制，不要加回探活。
3. 段合并只按偏移校验，不按内容；任何"镜像内容可信"的假设都不成立。
4. 下载器对镜像的请求必须现造新头（浏览器 UA），不带 Cookie/Authorization——账号凭据不外流。
5. 系统写入必须能认出"是不是自己写的"，否则还原会改坏用户配置。
6. CA 只为受管域名签发；ACL 收紧失败必须禁用 MITM。
7. 代理只绑 `127.0.0.1`；非受管域名只放行 443。
8. IP 级失败不建时间冷却/黑名单：只有游标前移换下一个候选；421 摘通道换候选重试一次。
9. 仓库页 html 永不缓存且零转换直出，数据请求一律回源（三次白屏教训，见 CACHE.md）；唯一入缓的整页是首页快照，单键不分登录态——跨账号保鲜期内拿旧页是已知取舍。
10. 下载器的段状态只存账本一份：流不存区间与游标，磁盘长度==账本游标恒成立——切尾/扩容只改账本，碰文件即回归重叠/零洞。
11. 下载器修正不读爬坡期的速度：起跑闸门期内不修、整个任务只修一次；无实测速度的通道不参选、不被切——用假速度调度等于瞎修。
12. 浏览器转交只认无 Range 的发布资产；下载器忙/启动失败必须回落直连，不能让浏览器下载失败。

## 13. 改动影响面

| 想改 | 牵动 | 容易漏 |
| --- | --- | --- |
| 路由语义 | `pool/route.rs`、`routes.json` 兼容、PAC 名单 | `IpNode` 回写格式；路由行由 hosts 并集自动派生 |
| 通道池 | `config.rs` 常量、`pool/mod.rs`、`pool/ledger.rs` | 常量是架构不是旋钮 |
| 下载器调度 | `download/schedule.rs`、`mod.rs`（切尾/扩容/派发） | 账本不变量破坏=重叠/零洞；面板生命周期规则 B |
| 总机转交 | `switchboard.rs` 的 `dl_takes` 名单 | 下载器忙必须回落直连；带 Range 不得误入 |
| 缓存 | `cache/` 键与目录、保鲜期、清扫阈值 | 首页单键不分登录态是已知取舍；禁止回加"html 缓存/引用冻结"（白屏教训，见 CACHE.md） |
| 系统写入 | `settings.rs` 备份/还原判定 | "只还原自己写的"不能松 |
| CA | `certgen.rs` 签发范围、`winsec.rs` ACL | ACL 失败必须禁用 MITM |
