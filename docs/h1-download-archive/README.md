# h1.1 下载架构存档(未编译,仅供参考)

来源:提交 `3b0bef8`("h1通道表内IP改无SNI直连",2026-12 前后)。
这是下载器唯一一套**实测跑通全流程**的 h1.1 架构:107MB 完整下载验证,
会话域按延迟升序串行试、内容域(release-assets 等资产域)4 路竞速首胜其余掐断。
之后主线在 `b3f6aaf` 迁去 h2 通道池,这套实现退役。

## 文件清单(原路径见文件名,下划线即目录分隔)

| 文件 | 原路径 | 内容 |
|---|---|---|
| `src_robot_h1_channel.rs` | src/robot/h1_channel.rs | h1.1 通道一条龙:host 查路由表 IP(表外系统 DNS)→ ALPN 只报 http/1.1 拨号 → hyper http1 握手 → 交通道+建连毫秒 |
| `src_tests_robot_h1_channel.rs` | src/tests/robot/h1_channel.rs | 通道专属测试 |
| `src_server_mitm_download_mod.rs` | src/server/mitm/download/mod.rs | 下载器主体:每片独占一条 h1 连接跑完即弃,不再用 h2 |
| `src_server_mitm_download_merge.rs` | src/server/mitm/download/merge.rs | 分片合并 |

## 演进链

- `58fe406` 新增 h1.1 通道一条龙,下载器改走 h1(176 例绿)
- `cd6c911` 通道改按延迟升序逐个试,游标置顶,真实请求当验活(177 例绿)
- `d26de89` 按 host 分类:会话域串行 / 内容域 4 路竞速,判定复用 h2 的 host_class(177 例绿)
- `3b0bef8` 表内 IP 改无 SNI 直连(带 SNI 拨 github IP 被干扰出现 connection error/403/301 打转;不发 SNI 只报 http/1.1,Host 由 HTTP 头带)——107MB 实测通过
- `b3f6aaf` 主线迁 h2,本架构退役

## 注意

- 本目录文件**不参与编译**(在 src/ 之外,cargo 不扫描);`.rs` 后缀仅为编辑器高亮。
- 代码引用的一些外围设施(死亡退避、SerialTab、dial_candidates 等)在当前主线已删改,
  直接拷回现主线**不能编译**;要复活需按现行接口重接。
- 现行主线里 h1 知识的活传承:分片拉取器的 Leg::H1 直拨(src/server/mitm/shard_fetch.rs)、
  dial_one_h1 / dial_host_h1(src/robot/hands.rs)、h1_send(src/server/upstream.rs)。
