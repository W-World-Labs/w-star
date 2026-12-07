# Star 低延迟实时传输与远控底座升级计划（UU 远程方向）

> **当前基线版本**：`w-star` v1.0.12（Rust 2024 / Tokio / Axum / Quinn / KCP-Tokio）
> **演进目标**：在完全向后兼容现有 HTTP/TCP/UDP 隧道与 CI 门禁的前提下，将 Star 从“通用内网穿透隧道平台”升级为 **低延迟、无队头阻塞、可观测、可自适应选点与快恢复的实时传输及远控底座**。

---

## 1. 五大核心技术难点与 Star 代码现状映射

| # | 技术难点 | 核心机理与业界挑战 | Star v1.0.8 代码现状诊断 |
|---|---|---|---|
| **1** | **跨运营商路由、晚高峰拥塞、端到端 RTT / P99 / Jitter** | 国内三网互联晚高峰排队与随机丢包；体验取决于 **P99 尾延迟** 与 **Jitter** 而非平均 RTT；单点中继绕路会锁死物理延迟下限。 | `star-control/src/web_tunnels.rs` 中 `agent_id == "auto"` 仅执行 `list_online_agents().into_iter().next()` 盲选；无 RTT/Jitter/Loss 测距、无运营商匹配、无 P2P 打洞；`star-agent/src/cluster.rs` 集群协调器为占位 stub。 |
| **2** | **TCP / QUIC / KCP 传输选择，UDP 封装后的队头阻塞（HoL）与重传延迟** | TCP/WSS 严格有序导致全连接 HoL；单一 QUIC 流或 KCP+TLS 有序流同样触发应用层 HoL；把实时 UDP 流量塞进可靠流会造成“双重重传 + 过期帧阻塞新帧”；KCP 激进重传在晚高峰易放大拥塞。 | ① `QuicTransport` 全连接仅开 **1 条** QUIC 双向流承载所有帧，未用 QUIC 原生多流也未启用 RFC 9221 Datagram；<br>② `KcpTransport` 在单一 `KcpStream(stream_mode=true)` 外包 `TlsStream`，存在全连接 HoL 且无 FEC/Pacing；<br>③ `star-tunnel/src/datagram.rs` 将 UDP 报文以 2B 长度前缀塞入可靠有序 `MuxStream`。 |
| **3** | **视频码率控制、突发流量、缓冲区积压（Bufferbloat）、MTU 分片和丢包恢复** | 视频 I 帧微突发易打爆浅队列；深缓冲区导致延迟飙升；超 ~1200B 触发 IP 分片（丢一片即全包作废）；低 RTT 靠 NACK/ARQ，中高 RTT/丢包需动态 FEC + Pacing + 限深丢旧保新。 | ① `Multiplexer` 所有流共享单一 FIFO `outbound_tx(128)` 且 `select!` 串行读写，大块数据会饿死控制/心跳/输入包；<br>② 收包队列满（64 帧）直接 `Frame::close` 暴力断流，无流控与丢旧保新语义；<br>③ QUIC 未启用 BBR 与低延迟调参，未限制 Datagram MTU；UDP 裸写上限 `65507`。 |
| **4** | **编码、解码、网络传输、输入反馈全链路延迟（Motion-to-Photon）** | 60fps 远控预算 35–55ms：输入采样(1-2ms) + 上行(RTT/2) + HID 注入(1-2ms) + 抓屏(4-8ms) + 零拷贝硬编(3-6ms) + 下行/FEC/极浅 JitterBuffer + 硬解(3-6ms) + 上屏(4-8ms)。输入必须绝对高优、本地光标隐藏 RTT、全链路打点定位瓶颈。 | 尚无端侧采集/硬编/硬解/HID 注入栈；通道层也未将“高优控制/输入”与“大吞吐数据/视频”做优先级隔离。 |
| **5** | **节点异常、网络切换、连接中断的监控、定位与恢复** | Wi-Fi/5G 切换、NAT 老化、静默黑洞丢包、边缘节点故障要求 **1–3s 检测 + 自动切流/迁点**，并能区分线路劣化与节点过载。 | ① `star-client` 心跳固定 **30s** 且 `metrics: None`，不统计 RTT/P99/Jitter；<br>② QUIC `max_idle_timeout` 与 Agent 过期均长达 **90s**；<br>③ 断线后死磕同一 `server_url` 指数退避（1s→60s），无跨节点重选、无 `QUIC→KCP→WSS` 自动降级；<br>④ `star-telemetry` 仅埋点 HTTP 请求，缺少传输层实时质量快照。 |

---

## 2. 升级可行性与系统边界

Star 的纯 Rust + Tokio + Quinn + KCP + Control/Agent 分层架构**完全具备升级为 UU 远程级底座的基因**，但工程边界必须清晰拆分为三层：

1. **软件传输与控制调度层（本仓库直接演进，Phase 1–3）**：
   消灭 HoL、落地 QUIC 原生多流 + RFC 9221 Unreliable Datagram + BBR + 优先级 QoS Multiplexer + 弱网链路质量估算 + 智能选点 + 协议竞速降级 + 快速迁移 + P2P 打洞信令 + 自适应 FEC/Pacing。
2. **远程桌面媒体与输入端侧层（Phase 4）**：
   先通过 Phase 1–3 底座直连 Sunshine/Moonlight 验证真实 1080p/4K 60fps 跨网体验；随后再以独立端侧 crate/应用落地抓屏 + 零拷贝硬件编解码 + GCC 码率控制 + Opus + 虚拟 HID 注入（不破坏现有 `star` CLI 体积门禁）。
3. **物理多线 BGP 节点网（基础设施层）**：
   软件优化可将 P2P 直连率与弱网抗抖动逼近协议理论极限；彻底打赢国内晚高峰跨网仍需后续部署多区域 BGP `star-agent` 边缘节点，Star 的多 Agent 架构已天然支持。

---

## 3. 分阶段升级路线图

### Phase 1：传输层去 HoL + 优先级 QoS + 弱网链路观测（立即实施）

**核心目标**：消除单流 HoL 与队列积压饿死问题，建立端到端 RTT / P99 / Jitter / 丢包实时观测与快速断链感知。

* **1.1 协议层扩展 (`star-proto`)** — *保持 IO-free / async-free 与老版本向后兼容*
  * `FrameType` 新增 `Datagram = 4`（不可靠低延迟数据报帧，允许在支持 Datagram 的载体上直通传输，在字节流载体上降级为帧传输且走丢旧保新策略）。
  * `FrameFlags` 新增：
    * `PRIORITY_HIGH = 0x08`（控制、心跳、输入反馈插队优先发送）
    * `UNRELIABLE = 0x10`（标记允许在拥塞/积压时丢弃，绝不阻塞关键流）
  * `ControlMessage::Heartbeat` 与 `HeartbeatAck` 增加 `#[serde(default)]` 前向兼容字段：
    * `client_ts_ms: Option<u64>`（客户端单调/毫秒发包时间，用于无时钟偏差的精确 RTT 测量）
    * `link_stats: Option<LinkStats>`（平滑 RTT、P99 RTT、Jitter、丢包率 ppm、发送队列深度、传输协议名）
  * 保持原有 8 字节 `FrameHeader` 格式不变，老节点/老客户端零破坏。

* **1.2 链路质量引擎 (`star-tunnel/src/metrics.rs`)**
  * 实现轻量无锁/低开销 `LinkMetricsTracker`：
    * 滑动窗口（默认 64–128 样本）精确计算 `rtt_min_ms`、`rtt_ewma_ms`、`rtt_p50_ms`、`rtt_p95_ms`、`rtt_p99_ms`。
    * 按 RFC 3550 计算 `jitter_ms`（相邻 RTT 差值平滑估计）。
    * 追踪心跳/探针连续超时次数、丢包率（`loss_ppm`）、Datagram 丢弃计数（Bufferbloat 指标）与实时发送排队深度。

* **1.3 优先级 QoS Multiplexer + Datagram 直通 (`star-tunnel/src/mux.rs` & `transport.rs`)**
  * **Transport trait 扩展**（提供默认实现，零破坏现有 WS/TCP/KCP/Memory 传输）：
    * `supports_unreliable_datagrams(&self) -> bool`
    * `max_datagram_payload(&self) -> Option<usize>`
    * `send_datagram(&self, payload: Bytes) -> ...` / `recv_datagram(&self) -> ...`
    * `transport_name(&self) -> &'static str`
  * **多级优先级调度器**：
    * 将单一 `outbound_tx(128)` 拆分为独立通道：`priority_tx`（Control / Heartbeat / Close / `PRIORITY_HIGH` 帧）、`normal_tx`（普通业务流）与 `datagram_tx`（不可靠实时包，限深队列 + **Drop-Oldest 丢旧保新**，防止 Bufferbloat）。
    * 出站发送循环采用严格优先 + 防饿死配额（优先排空 `priority_rx`，再调度 `datagram_rx` 与 `normal_rx`）。
  * **QUIC 深度调优 (`QuicTransport`)**：
    * 开启 **BBR 拥塞控制**（`quinn::congestion::BbrConfig`）替代默认 Cubic，显著降低排队膨胀与尾延迟。
    * 启用 **RFC 9221 Unreliable Datagram**（配置合理 `datagram_receive_buffer_size` / `datagram_send_buffer_size`），实时 UDP 报文经 QUIC Datagram 直通，**彻底消除 HoL 与双重重传**。
    * 调整 `initial_mtu(1200)`、`mtu_discovery_config`（启用 DPLPMTUD 防 IP 分片）、`keep_alive_interval(5s)`、`max_idle_timeout(15s)`，将黑洞感知从 90s 压低至 15s 以内。
    * 提供原生多流辅助能力（`open_bi_stream` / `accept_bi_stream`）与连接迁移观测。
  * **KCP 弱网防护调优 (`KcpTransport`)**：
    * 可配置窗口与 MTU（1200B），保持 `fast_mode`，补充发送缓冲约束与较短 keepalive，降低晚高峰重传风暴风险。

* **1.4 弱网仿真与回归测试 (`star-tunnel/tests/impairment.rs`)**
  * 实现内存弱网损伤器 `ImpairedTransport`（支持可配置基础 RTT、抖动、随机丢包、突发丢包、带宽限速）。
  * 自动化验证断言：
    1. 优先级隔离：在普通流持续打满 32KiB 大包时，高优控制/输入帧仍能以极低延迟插队送达；
    2. Datagram 无 HoL & 丢旧保新：下游消费变慢时自动丢弃旧包保最新帧，绝不触发整条连接断流或延迟无限膨胀；
    3. QUIC Datagram 端到端转发：真实 Quinn 环回验证 UDP 报文经 QUIC Unreliable Datagram 零分片、保边界收发；
    4. `LinkMetricsTracker` P50/P99/Jitter 与黑洞连续超时检测精确性验证。

* **1.5 Agent 与 Client 实时链路接入 (`star-agent` & `star-client`)**
  * `star-agent` & `star-client` UDP 转发支持自动优先走 **Unreliable Datagram 通道**（当载体为 QUIC 且载荷 ≤ 安全 MTU 时零 HoL 直通；超长报文或非 Datagram 载体自动优雅回退到既有流封装，100% 兼容）。
  * `star-client` 心跳默认缩短为 **5s**（支持 `STAR_HEARTBEAT_SECS` 配置，最低 1s），每次心跳携带 `client_ts_ms` 与最新 `LinkStats`，收到 `HeartbeatAck` 即更新 RTT/P99/Jitter；连续 3 次未回包立刻判定链路黑洞并主动断开重连（无需苦等 90s）。
  * `star-agent` 在收到 `Heartbeat` 时原样回填 `client_ts_ms` 并记录各隧道实时链路质量。

---

### Phase 2：智能选点调度 + `auto` 协议竞速降级 + 快速故障迁点

**核心目标**：解决跨运营商盲选节点、UDP 限速/封杀以及节点故障/网络切换后的秒级自愈。

* **2.1 控制面与节点健康评分 (`star-control` & `star-agent`)**
  * Agent 心跳上报实时指标：活跃隧道数、活跃流数、当前节点负载/丢包告警、可选 ISP/标签（`STAR_AGENT_ISP` / `STAR_AGENT_PROBE_LISTEN`）。
  * Agent 开放轻量化 **UDP/HTTP 测距探针**（`GET /v1/probe` + 可选 UDP Echo），客户端可并发向候选 Agent 发送探针，测得真实 RTT + Jitter + Loss。
  * `star-control` 的 `auto` 选点从 `.next()` 升级为按健康状态 + 区域偏好 + 负载加权选择，同时在 `/v1/regions` 返回完整探测所需端点与负载摘要。
* **2.2 客户端 `--transport auto` 竞速/降级与跨节点自愈 (`star-client`)**
  * 新增 `--transport auto`（保留 `websocket`/`tcp`/`quic`/`kcp` 显式指定）：按 **QUIC → KCP/TLS → WSS** 自动探测可用性与延迟，遇到企业网/运营商 UDP 阻断或严重限速时秒级回退到 WSS。
  * 断线或黑洞检测触发时：
    * 重新向 Control 拉取当前在线节点列表并快速测距选出最优健康节点，而不是死磕原故障节点；
    * 采用快速首轮重连（200ms → 500ms → 1s → 指数退避上限 15s）+ 随机抖动防止重连风暴。
* **2.3 传输层可观测性 (`star-telemetry`)**
  * 新增传输会话质量事件上报（协议类型、RTT P50/P99、Jitter、丢包率、重连/降级原因与恢复耗时），接入现有 `xradar` 非阻塞通道。

---

### Phase 3：P2P NAT 穿透直连 + 自适应轻量 FEC + 发送 Pacing

**核心目标**：能直连的端到端流量不绕中继，必须中继的高丢包弱网靠 FEC/Pacing 稳住尾延迟。

* **3.1 P2P 打洞信令与中继热切**
  * `star-control` 新增轻量化会话信令端点（交换 STUN 反射地址与候选列表）；`star-agent` 内置轻量 STUN 地址反射。
  * 双端优先建立 P2P QUIC-over-UDP 直连；若对称 NAT 穿透失败或直连丢包 > 阈值，**毫秒级热切至最优 `star-agent` Relay**（零中断业务切换）。
* **3.2 自适应 FEC 与 Pacing**
  * 在 `star-tunnel` Datagram 通道层增加可选自适应 FEC（低丢包关闭，1%–10% 动态启用 10%–30% XOR/RS 冗余）与微突发令牌桶 Pacing（吸收视频 I 帧突发，防止打爆浅队列）。

---

### Phase 4：完整远程桌面媒体与输入栈（UU 远程业务闭环）

* **4A（实战验证闭环）**：将 Phase 1–3 升级后的 Star 隧道直接对接 **Sunshine + Moonlight**，在跨运营商与晚高峰环境下压测 1080p/4K 60fps 端到端延迟、P99 与抗丢包表现。
* **4B（自研一体化端侧，独立 crate/发布物，不增加现有 CLI 体积）**：
  * 被控端：DXGI/WGC / ScreenCaptureKit / PipeWire 零拷贝抓屏 + NVENC/QSV/AMF/VideoToolbox 超低延迟硬编（无 B 帧 + GDR + 动态码率 GCC）+ Opus 音频 + 虚拟键鼠/手柄 HID 注入。
  * 控制端：硬件零拷贝解码 + 本地光标渲染 + 极浅自适应 Jitter Buffer + 全链路逐段耗时监控 HUD。

---

## 4. 工程红线与兼容性约束

1. **架构分层**：`star-proto` 严禁引入 IO / async 依赖；依赖方向严格保持 `star-proto → star-tunnel → control/agent/client/sdk`。
2. **协议前向兼容**：所有新增 `ControlMessage` 字段必须带 `#[serde(default)]`，新增帧类型/标志位对老端无破坏。
3. **依赖与安全策略**：遵循 `deny.toml` 与 `scripts/check-dependency-graphs.sh`（禁用 `aws-lc-rs`/`aws-smithy-*`，保持统一 `ring` TLS provider，QUIC/KCP 强制校验证书与 hostname）。
4. **验证标准**：每阶段改动均需通过 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`、`cargo test --workspace --all-features --locked` 与弱网回归测试。

---

## 5. 实施进度跟踪

### 2026-12-07 验证与修复

- FEC 解码按到达顺序淘汰旧组，拒绝异常分片后不保留状态；连续 65,540 组数据的丢包恢复验证跨过了 16 位序号回绕。
- 修复机器连接时双方同时提交应答的问题。被控端发布发起方地址，控制端提交应答并等待；双方均可先启动。
- 收集活动网卡地址，避免 VPN 默认路由遮蔽局域网地址；STUN 回包校验来源，并使用随机 nonce。
- CLI 和被控端共用 UDP 转发实现，任一方向失败、任务取消或空闲 60 秒时结束整个会话；被控端最多保留四个会话。
- 本机实际启动 `star-control`、`star`、`star-remote`，两种启动顺序各验证了 30 个 UDP 报文往返（含空报文），并验证候选地址覆盖被拒绝、机器撤销后停止转发。W-ID 身份提供方在本地模拟，未据此宣称真实账号、公网 NAT、跨运营商或屏幕采集验收通过。
- 心跳按固定周期发送，发送与等待共用超时，忽略时间戳不匹配的旧应答；注册失败退避，重连时取消旧连接的转发任务。实际 CLI 在本地 1 秒心跳、连续 2 次丢失且注入迟到应答时，约 2.51 秒重连并关闭旧本地 TCP 连接；TCP 半关闭后的响应、发送阻塞时的主动关闭也已验证。
- 机器注册通过单条 SQL 原子限制每用户 32 台，中文名称按 Unicode 字符计数；本地同时发送 64 个注册请求，配额未超限，删除后可复用名额。机器与 P2P 响应统一禁止缓存，非法心跳不消耗邀请，轮询只检查目标会话的有效期；运行时 OpenAPI 与仓库快照已补齐这些接口。
- 修复机器页和隧道页的 HeroUI v3 表格结构，避免列表渲染崩溃；机器页增加邀请倒计时和过期重建、页面内重命名与解绑确认。浏览器连接本地真实控制面、使用模拟登录身份，验证中文名称限制、创建、复制内容、60 秒到期、重建邀请、名称同步及解绑后清除令牌卡片。
- 链路丢包统计改为近期探测窗口，排除尚未完成的探测，RTT 最小值跟随窗口刷新并拒绝非法样本；50,000 次成功后出现 3 次丢失可正确反映为最近 64 次中的 4.6875%。Pacing 移除 250ms 等待上限、按原速率结算变速前额度并修复低码率配置的边界崩溃；100kbps 下 64KB 报文实际等待约 5.03 秒。
- 接收侧可靠流与数据报流共用限额检查，待接收队列满时拒绝新流，控制队列过载时关闭连接，避免阻塞全部转发。80 条新流挤满 64 槽接收队列后，现有流和控制消息仍可继续；另验证流上限、保留流号 0 的拒绝，以及原始心跳 ACK 不再被反射。
- 远控基准将心跳应答与视频发送分离，按时间戳匹配 RTT 探测，不再等待应答时暂停接收视频；定时排空最后一帧，按实际解码计数。单帧、1Mbps 45 帧、20Mbps 120 帧的无损环回分别完整解码；3%/1Mbps 解码 44/45，15%/20Mbps 解码 119/120，每组均记录 10 条去重输入。丢包按指定百分比累计，报告明确标注合成编解码、RTT/2 网络估算及 4ms 渲染假设，不能作为真实屏幕与操作系统输入延迟的验收。
- 媒体重组拒绝越界、超大分片及帧元数据冲突，近期完成或淘汰的帧不再重复组装；按可回绕序号排序待播放帧，并在组装前检查 50ms 过期。容量限制为 8 个未完成帧、2 个待播放帧，每帧最多 8MiB；切片函数返回 `Result`，超限明确报错。独立程序复现并验证四项旧缺陷、1024 个未完成帧突发及 8MiB 边界；35 项既有隧道测试、4 项远控测试和工作区 Clippy 通过，15% 丢包基准不再对同一过期帧重复计数。
- 被控端心跳使用固定周期与完整请求超时，只有收到成功确认才显示在线；Ctrl+C 取消请求并等待活动桥接任务退出，撤销令牌时同样清理。2 秒配置下，延迟响应、卡住响应头及响应体的实际请求间隔为 2.001–2.004 秒，Ctrl+C 退出约 1–4ms；本地真实控制面和两种接入顺序的 UDP 往返验证通过，身份提供方仍为本地模拟。
- 直连桥接固定第一个本地客户端，避免其他进程改变回包目标；已建链端继续应答匹配对端和令牌的打洞 SYN，不反射 ACK。实际 UDP 代理连续丢弃一侧 150ms 内的打洞 ACK 后恢复连接，12 个双向 FEC 报文覆盖空报文及 8KiB；同时验证错误来源与令牌被忽略。CLI 的动态监听端口现在显示实际地址，两种接入顺序各 30 次往返及机器撤销验证通过。
- 机器管理 CLI 统一使用 5 秒连接超时、10 秒完整请求超时，校验名称、必填响应字段、目标机器与邀请令牌。真实本地控制面验证列表、创建、修剪名称、改名、邀请和删除；故障注入覆盖错误响应及响应头/响应体卡住，五种命令实际约 10.01 秒报错退出；40 项既有客户端测试与工作区 Clippy 通过。
- 手动测距与 HTTP 隧道自动选点复用完整探测响应校验，核对成功标志与节点 ID，读取响应体后才计时成功并复用 HTTP 连接。自动选点结合尾延迟、抖动与失败率，单一候选也须探测；取消时收回所有探测任务。实际 CLI 和选点函数故障注入验证稳定节点优先于半数失败、错误节点、HTML 与卡住响应体，失败目录不被当成成功，40 项客户端测试与工作区 Clippy 通过。
- 登录凭据与含隧道令牌的配置共用私有临时文件、同步写入和原子替换；Unix 文件从创建起即为 0600，配置变更遇到损坏或不可读文件时保留原件。复用锁定的 `tempfile`，由测试依赖转为运行依赖，锁文件未变；40 项客户端测试、工作区 Clippy 和两种依赖图门禁通过。临时目录内验证权限、符号链接、替换失败清理、设置保留及 50 次写入/4190 次并发读取，未接触真实用户凭据。
- 设备登录用同一有效期约束轮询间隔与在途请求，支持 Ctrl+C 取消，拒绝空令牌并保留旧凭据，优先显示完整验证链接。沿用现有 W-ID SDK 的状态机；本地模拟验证短有效期、超长间隔、请求中途过期、时间溢出、两阶段取消、拒绝授权、空令牌、成功与 `slow_down` 退避，后者第二次请求至少间隔 10 秒。40 项客户端测试与工作区 Clippy 通过，未操作真实账号登录态。
- FFmpeg 编码器列举改为可取消的异步子进程，3 秒超时后清理；只接受成功退出和精确编码器名称。命令预览支持输入覆盖与 shell 引号，macOS 默认按屏幕名称选择，避免依赖设备序号；明确列举尚未验证 GPU 和录屏权限。验证挂起子进程约 3.01 秒退出、Ctrl+C 清理、失败/相似名称拒绝、特殊字符参数完整保留，以及两种被控端接入顺序；未实际采集屏幕。4 项远控测试与独立 crate Clippy 通过（依赖仍有既有 ring provider 弃用提示）。
- H.264 Annex-B 解析支持混合三/四字节起始码和跨输入块边界，只有 IDR 切片标记为关键帧；增量扫描避免反复扫描整个待完成 NAL，丢弃前导无效字节，单 NAL 含起始码限制为 8MiB，超限返回错误并复位。FFmpeg 实际编码的 4 帧样本原先只读出 6 个 NAL，修复后在全部 9,688 个切分位置及逐字节输入下均完整还原 9 个 NAL、2 个 IDR；另验证 32MiB 前导垃圾、精确容量边界与出错后恢复。8MiB 按 7 字节分块处理约 0.33 秒；4 项既有远控测试和 Clippy 通过。当前输出仍是 NAL 单元，完整视频帧组合与 HEVC 解析尚未实现。
- 同一机器的待领取邀请改为原子占位，重复请求返回 409 并释放临时信令，不再覆盖原邀请。被控端心跳报告是否还有会话空位，满额时控制面将邀请标记为忙碌，客户端在应答或轮询时显示原因；旧端省略字段仍可接入。32 个并发连接只生成 1 个邀请，另 31 个冲突，连续 4,100 次冲突未耗尽信令容量；实际建立 4 条 UDP 会话后第 5 个 CLI 约 2.09 秒收到忙碌错误。一条会话空闲退出后，另三条仍通信，释放空位可重新接入；撤销机器后被控端退出。97 项既有控制面/客户端测试、4 项远控测试及两处 Clippy 通过，OpenAPI 快照已从运行中的控制面刷新；身份提供方仍为本地模拟。
- HID 去重按最近 256 个序号保留状态，淘汰旧序号后继续拒绝其迟到副本，修复按到达顺序淘汰导致旧按键重新被处理的问题；兼容窗口内乱序和 `u32` 回绕，每个会话独立初始化。独立验证覆盖 255/256 边界、半序号空间歧义、大步前进和 100,000 个确定性事件，与不回绕参考模型一致；记录器确认按键释放和 256 次鼠标事件后的旧按下包被拒绝。4 项既有远控测试与 Clippy 通过，未新增测试文件或向操作系统注入输入。
- CLI 所有隧道入口统一传递 JSON 输出选项，移除丢弃输出配置的旧包装函数，运行日志统一写标准错误。实际 CLI 验证裸端口、TCP、UDP、通用隧道、HTTP 直连/令牌/临时、quick、serve 九条路径，强制重连前后各输出一行可解析的 ready JSON，端点、协议及临时元数据一致；环境变量输出设置同样有效。文件分享的动态端口与真实监听一致，可用密码读取临时样本；默认文本横幅保留在标准错误。40 项既有客户端测试和工作区 Clippy 通过，未创建真实公网隧道或使用用户凭据。
- 隧道注册遭明确拒绝时，错误从连接循环传至 CLI，退出码由误报成功的 0 改为 1；连接令牌和文件分享共用路径同样传播失败。实际验证九条连接入口及默认文本输出都以 1 退出且不发 ready，另验证 TCP、HTTP 令牌、quick、serve 首次成功后重连被拒绝，只保留首次 ready。正常重连仍通过九入口验证；目标端口 0 和未知 `--proto` 在解析参数时以 2 拒绝，P2P 动态监听端口 0 保留。40 项既有客户端测试与工作区 Clippy 通过。
- 隧道申请、临时隧道、连接令牌解析及状态/区域查询复用机器管理原有的 5 秒连接、10 秒完整请求超时，移除无限等待路径；`status` 与 `regions` 遇 HTTP 失败或无效 JSON 时返回失败，不再输出 null 后以成功退出。九种 CLI/实际函数调用在卡住响应头和响应体时均约 10.01–10.06 秒结束，可选区域查询保留默认地址回退；模拟 W-ID Bearer 的申请函数、真实本地控制面的机器增删改查及九条正常隧道入口验证通过。40 项既有客户端测试与工作区 Clippy 通过，未访问真实用户凭据或生产控制面。
- `star quick` 区分未指定传输与显式 WebSocket，修复 `--transport websocket` 被默认自动策略覆盖；命令行优先于环境变量，未指定时 quick 仍自动降级，其他控制面隧道仍默认 WebSocket。本地真实 WebSocket 与 UDP 黑洞验证：修复前显式 WebSocket 发送 6 个 QUIC 包并等待约 5.06 秒；修复后命令前/后的显式选项、环境变量和命令行覆盖均未发送 UDP 探测，默认 quick 与显式 auto 仍在 QUIC 超时后成功回退到 WebSocket。40 项既有客户端测试与工作区 Clippy 通过。
- CLI、Agent、SDK 的 WebSocket 传输对象用现有 Tokio JoinSet 持有读写任务，显式关闭时取消并等待任务结束，传输对象丢弃时同样停止 I/O；未给 Multiplexer 增加 Drop 行为。真实 WebSocket 独立程序先复现关闭、丢弃和接收队列满时对端仍不断开，修复后均断开；再验证发送队列堵塞、复用连接主动关闭及关闭前双向帧传输。显式关闭与队列拥塞的本机对端断开观测均小于 2ms；实际 CLI 的 WebSocket 选择与 QUIC 超时回退继续通过。90 项既有 Agent/客户端/SDK 测试及工作区 Clippy 通过。
- SDK 创建隧道为连接、注册分别设置 5 秒上限，注册发送与等待共用期限；失败或取消创建时回收复用连接，拒绝目标端口 0，成功句柄保持显式关闭语义。独立真实 TCP/WebSocket 验证拒绝、异常响应、取消、成功后关闭、连接握手超时和注册超时：原实现失败后对端持续打开，修复后及时断开，两种超时约 5.003 秒；无效端口不打开连接。40 项既有客户端测试、1 项 SDK 文档测试与工作区 Clippy 通过。
- SDK 与 CLI 共用 Multiplexer 的心跳探测实现，移除 SDK 只发不收的循环；SDK 读取回执、记录 RTT、处理服务器关闭通知，并在连续 3 次探测超时后关闭连接。真实 SDK/TCP 验证固定 5 秒周期、带时间戳及旧版无时间戳回执、过期回执忽略、连续丢失回执约 15 秒断开；CLI 实际失联重连与半关闭回归继续通过。既有客户端、隧道及 SDK 测试和工作区 Clippy 通过。
- SDK 的 TCP 转发复用 CLI 已验证的双向半关闭实现，迁入 MuxStream；移除 SDK 分别启动且无法回收的读写子任务。SDK 用 JoinSet 持有转发流，连接结束时取消并等待所有流，句柄 close 等待清理完成。真实 SDK 验证请求 EOF 后回复、8 条空闲 TCP 连接关闭、带排队数据的主动关闭与对端断线、UDP 双向数据及端口释放；原实现 8 条本地 TCP 均残留且无法传递 EOF，修复后全部结束。CLI 半关闭与失联重连回归、既有客户端/隧道/SDK 测试和工作区 Clippy 通过。
- SDK 显式启用与 CLI 相同的 Rustls/WebPKI WebSocket TLS 功能，修复单独构建 SDK 时 wss:// 报 TLS support not compiled in、被工作区功能合并掩盖的问题。仅构建 star-sdk 的真实调用先复现未启用 TLS，修复后本地 TLS 1.3 服务收到握手并由 SDK 以 UnknownIssuer 拒绝不受信任证书；未放宽证书校验，未连接生产服务。SDK 文档测试、工作区 Clippy 与默认/全功能依赖图门禁通过。
- CLI 修复 DebugCtx 丢弃区域与 HTTP 不使用已保存区域的问题；区域按子命令选项、命令前选项、保存配置的顺序选择，直接服务器带 /ws 时在正确的 /v1/regions 路径查询。两个本地真实 WebSocket Agent 验证 20 个直接 CLI 场景；仅重定向配置路径的源码副本再验证 30 个场景，包括五类命令的已保存区域与覆盖顺序，未修改真实配置。未知区域保留回退，40 项既有客户端测试与工作区 Clippy 通过。
- SDK list_tunnels 移除未经查询就返回空列表的占位成功，改为可匹配的 UnsupportedOperation 错误并指出控制面 GET /v1/tunnels 与 W-ID 用户认证要求。核对现有列表路由的身份解析逻辑，独立 SDK 调用验证错误类型与提示且没有建立连接或发送隧道令牌；SDK 文档测试与工作区 Clippy 通过。README 补充 SDK 创建期限、心跳、显式关闭及列表能力边界。
- 复用流拥塞重置后不再把同编号的后续数据重新接纳为新连接：先复现单流 200 段数据产生 4 次 accept，修复后仅 1 次。复用现有 RST 标志区分错误重置与正常 FIN，重置取消挂起读写并返回 StreamReset，正常半关闭仍允许回复；拒绝/关闭编号精确记录，按奇偶编号合并连续区间，超过 4096 个碎片区间则结束连接以约束内存。真实 SDK/TCP 验证无重复本地连接且新流可双向转发；线路检查覆盖迟到可靠/UDP 数据、准入拒绝、所有写通道及三种挂起读取。独立实际源码校验 100 万连续编号仅占两区间、10 万乱序操作匹配集合、u32 边界及碎片上限。既有协议/隧道/客户端/SDK 测试、CLI 重连与半关闭回归、工作区及远控 Clippy 通过；只调整既有背压测试以接受明确的流重置错误。
- 字节流零长度写入不再发出会被误解为 EOF 的空 DATA 帧，接收端同样忽略空 DATA，正常 EOF 仍由 Close 传递；零长度 UDP 数据报继续作为有效消息。空读取缓冲区立即返回且不等待输入。独立程序先复现五条字节写入路径截断后续数据与两种空缓冲读取阻塞，修复后五条路径均完整收到 beforeafter、两种读取立即返回，并验证线路空 DATA 不创建新流、流中空 DATA 不结束读取、空 DATAGRAM 正常交付。既有隧道/客户端/SDK 测试及工作区 Clippy 通过。
- star status 补齐现有 W-ID 登录凭据，修复已登录仍匿名调用受保护 /v1/tunnels 而得到 401 的问题；缺失/空白凭据在发请求前退出，401 提示重新登录，公开 regions 与区域发现不附带令牌。配置和凭据路径隔离的 CLI 源码副本先复现匿名请求，再验证有效/缺失/过期凭据、公开接口无认证、500/非法 JSON 及响应头/正文各 10 秒超时；真实本地控制面与模拟 W-ID 验证两个用户仅返回各自的已入库隧道。未读取或修改真实登录态，40 项既有客户端测试和工作区 Clippy 通过。
- 控制面地址解析修复显式 server 被已保存 control_url 覆盖的问题：控制地址参数、服务器参数、保存控制地址、保存服务器地址依次生效，保留 WS 到 HTTP 转换。隔离配置与凭据的实际 CLI 源码副本先复现四类命令访问错误服务，修复后 status/regions/probe/临时 HTTP 共 24 个参数、环境变量和保存配置组合均访问预期本地服务；40 项既有客户端测试和工作区 Clippy 通过。
- Agent 会话统一回收复用连接，覆盖注册超时、错误首包、拒绝、正常结束与处理任务取消；拒绝消息入队后给对端最多 1 秒读取并断开的收尾时间，避免立即关闭丢掉错误原因。真实 Agent/TCP/WebSocket 先复现八类会话结束后连接仍开着，修复后全部断开，静默握手约 10 秒结束，拒绝错误码保留；实际 CLI 两种传输均收到 4003 并以 1 退出且没有 ready 事件。独立调用实际会话包装代码验证握手中途取消会关闭 TCP。49 项既有 Agent 测试和工作区 Clippy 通过。
- Agent 心跳过期扫描在移除路由后返回待关闭的复用连接，由后台任务在注册表锁外关闭；修复路由消失而失联连接与会话仍驻留的问题。真实 TCP 双连接对照使用 2 秒心跳期限和原有最小 10 秒扫描周期：旧实现 11 秒后失联连接仍打开；修复后约 9.97 秒首次扫描断开失联连接，持续心跳的另一连接保留路由并收到 20 次回执。49 项既有 Agent 测试与工作区 Clippy 通过。
- 外部域名授权与释放首先检查 HTTP 成功状态，修复失败响应正文 allow:true 被接受、以及释放 HTTP 失败仍被记为成功的问题。保留成功响应内的明确允许/拒绝语义，所有非成功 HTTP 状态均按授权服务异常处理。独立实际授权代码覆盖 14 个状态/正文组合，真实 Agent 再验证 200 允许/拒绝以及 401/403/429/500/302 携带 allow:true 均不获准，仅成功会话触发释放。49 项既有 Agent 测试与工作区 Clippy 通过；未请求真实外部授权服务。
- Agent 公共 TCP/UDP 端口池按配置的非零起点顺序分配并在排他上界回绕，修复非整齐区间起点偏移；零起点、空区间和反向区间返回明确错误并记录日志，避免暴露端口 0 或算术 panic 毒化注册表锁。独立实际注册代码先复现 31001..31004 分配为 31003/31001/31002、零端口和反向区间 panic，修复后验证顺序、耗尽、释放重用、单端口池及 65535 上边界。真实 Agent 的三类无效区间均对 TCP/UDP 返回 5001，随后 HTTP 注册仍正常。49 项既有 Agent 测试与工作区 Clippy 通过。
- Agent 隧道编号保留完整 UUID v4，避免截成 8 位后发生碰撞、覆盖现有隧道及路由索引。原生成表达式本次在 111,750 个编号内出现重复；修复后 100,000 个编号均为有效完整 UUID，4,096 个实际注册验证默认域名、所属用户及编号查找，移除一半后其余路由保持完整。真实 Agent 的 TCP/WebSocket 分别验证自动和自定义域名注册及清理，49 项既有 Agent 测试与工作区 Clippy 通过。
- Agent 同名 HTTP 隧道接管时立即关闭被替换的连接，并共享接管标记，使旧会话清理不再释放新会话的域名声明。独立真实 Agent 先复现旧 TCP/WebSocket 会话在接管后仍回复心跳、4 轮接管产生 8 次声明释放；修复后旧连接均关闭，新连接心跳和实际 HTTP 代理正常，且仅新会话退出时释放声明，共 4 次。本次使用本地模拟声明服务；49 项既有 Agent 测试、35 项隧道测试及工作区 Clippy 通过。
- Agent 公共 TCP/UDP 端口先完成操作系统绑定再返回 Assigned，绑定失败返回 5001；监听器固定关联当前隧道，隧道退出或断线时先停止并等待所有公共连接/UDP peer，再释放端口。移除脱离会话的旧监听路径，公共 TCP 复用 SDK/CLI 的双向半关闭桥接。真实 Agent 先复现退出后端口仍占用、占用端口却注册成功；修复后 4 类端口场景及 8 轮 TCP/UDP 交替复用通过，验证 EOF 后回复、空 UDP 数据包、多 peer、断线和活动连接回收，SDK 转发及同名接管回归正常。49 项 Agent 测试、35 项隧道测试、工作区与独立远控 Clippy 通过。
- HTTP 分块/未知长度上传读取失败时立即结束隧道流并返回 502，与已有定长上传错误处理一致，不再把已收到的残缺数据重新包装成完整请求。真实 Agent 对畸形分块和中途断开先复现残缺内容被转发且收到 200；修复后两者均不触达上游并返回 502，同一隧道后续完整分块上传仍正确转发并返回 200。49 项既有 Agent 测试及工作区 Clippy 通过。
- HTTP 分块响应改为增量解码，正确等待跨读取边界的数据和 CRLF，逐段输出大块内容，验证结束块及 trailers，并限制分块头/尾部元数据长度；无效尺寸、溢出、错误分隔符及中途 EOF 向客户端传播正文错误，不再静默完成。真实 Agent 先复现合法拆包得到空正文及坏响应显示成功，修复后 7 类实际 HTTP 响应场景通过；生产解码器验证 1,891 种三段拆分，16 MiB 单块按 1 KiB 输入时待解码缓冲峰值 1,033 字节。移除验证代码中的解码副本并迁移既有检查，总计 49 项 Agent 测试通过，上传回归及工作区 Clippy 正常。
- HTTP 上游响应头复用锁文件中已有的 httparse 解析器，缺失/残缺响应头、错误版本/状态/字段、超过 64 KiB 或 128 字段的响应头均返回 502；不再回退为 200 原始正文。保留不透明头值和重复字段，跳过 100/103 等临时响应读取最终响应，过滤 Connection 指定的逐跳字段，拒绝冲突长度、长度与分块并存、不支持的传输编码及尚未实现的协议升级。真实 Agent 先复现 6 类错误响应均为 200，修复后 17 类响应头场景、分块响应与上传回归通过；49 项既有 Agent 测试和工作区 Clippy 通过，锁文件仅新增 Agent 对已有 httparse 的直接引用。
- HTTP 响应按分块、Content-Length 或关闭连接三种正文边界处理：保留合法长度，短响应向客户端报错，额外字节不越过声明边界，收到完整正文即可结束；HEAD、204、304 及零长度响应立即释放上游流，HEAD/304 保留长度元数据。客户端重置连接时，正文等待任务及时退出。真实 Agent 先复现短正文静默成功、额外字节泄漏及完整/无正文响应持续占用流；修复后 8 类正文场景和两种客户端重置场景通过，17 类响应头、7 类分块响应及上传回归正常。49 项既有 Agent 测试与工作区 Clippy 通过。
- CLI 的 server/token/region/subdomain 统一为一套全局参数，移除子命令中的重复定义；参数可置于适用子命令前后，显式值覆盖环境变量，重复参数最后一次生效，并避免 authtoken/config set-region 的位置参数与全局参数 ID 冲突。先以隔离 CLI 复现 8 个 REST 调用忽略前置 server；修复后 24 个实际 WebSocket 注册、8 个 REST 调用、4 个 serve/P2P 嵌套调用及 2 个隔离配置写入验证通过，24 个控制地址与 30 个区域回归正常。40 项既有 CLI 测试和工作区 Clippy 通过，未修改真实用户配置或凭据。
- 多路复用器记录连接关闭状态，本地主动关闭和远端断开后 open_stream 立即返回 ConnectionClosed，且优先于流数量限制，不再向已清理的状态插入无效新流；事件循环开始清理时关闭两条发送队列，及时唤醒阻塞写入。独立实际库先复现 4 类关闭后创建行为，修复后流计数保持零；模拟 1 秒关闭耗时的传输中，两条满队列上的写入在本次约 86 微秒内退出，SDK TCP 半关闭/活动连接及 UDP 释放回归正常。35 项既有隧道测试、工作区与独立远控 Clippy 通过。
- HTTP 请求与响应复用逐跳字段/原始正文边界过滤，处理 Connection 指定字段及代理认证字段；请求头以原始字节构建，保留合法不透明值和重复字段，非法 Connection token 在创建上游流前返回 400。真实 Agent 先复现定长/分块上传均转发连接专用信息并丢弃非 UTF-8 头值；修复后两种上传均保留普通 Authorization、重复字段及原始字节，去除逐跳字段并正确重建长度，错误字段不触达上游。17 类响应头、上传和正文长度/取消回归正常，49 项既有 Agent 测试及工作区 Clippy 通过。
- 增加多路复用器双向 reset_stream，立即释放逻辑流槽位并取消本地/对端 I/O；HTTP 请求的正常结束、错误退出和未来被取消均持有明确清理责任，避免仅发送半关闭而留下未被对端见过的流。真实 Agent 先复现 300 次失败上传后正常请求也无法到达上游；修复后 300 次失败上传不影响随后正常请求，另 300 次等待上游响应头时的客户端取消均回收两端流。验证重置前后槽位复用、未知编号、远端 FIN 后重置以及新流半关闭回复；HTTP 请求/响应头、正文边界、分块及 SDK 转发回归正常。49 项 Agent 测试、35 项隧道测试、工作区与独立远控 Clippy 通过。
- 公共 TCP 接入复用协议已有 NewStream 通知，客户端无需等待首个 DATA 就连接本地服务，支持服务端先发欢迎消息。真实 Agent/SDK 的 TCP 和 WebSocket 均先复现双方等待，修复后欢迎消息先到、后续请求回复正常；独立线路验证 80 次重复通知不重复接纳或挤占控制队列、心跳、流上限重置、正常半关闭回复、已退役编号及编号零。8 轮 TCP/UDP 端口复用与 SDK 转发回归、49 项 Agent 测试、35 项隧道测试、SDK 文档测试及工作区和独立远控 Clippy 通过。旧客户端仍需首个负载才能连接本地服务。
- Agent、CLI 和 SDK 在转发失败时明确重置逻辑流；本地 TCP 连接失败不再先发送正常 FIN，以免对端误判为单向结束并遗留另一方向。实际 SDK 先复现 300 次拒绝连接后耗尽 256 个名额、服务启动仍不能连接，以及 TCP/WebSocket 公网重置后本地连接残留；修复后 CLI 与 SDK 各 300 次失败均收到重置并恢复服务，各 8 次本地 TCP 重置释放所有流，两种传输公网重置均关闭本地连接。SDK 半关闭/活动连接/UDP 与 CLI 半关闭/失联重连回归、49 项 Agent 测试、40 项客户端测试、35 项隧道测试、SDK 文档测试及两处 Clippy 通过。
- Agent UDP peer 空闲或错误结束后明确重置并回收两端逻辑流，移除只发送单向 FIN 的收尾，修复空闲会话积累至 256 个后无法接收新 peer。独立运行实际 Agent UDP 函数，仅将验证副本的空闲期限改为 20 毫秒：原实现第 257 次无法接入、残留 256 个流；修复后同一公共 peer 连续 300 次超时重连均可双向传包，两端流计数归零。生产期限仍为 120 秒；真实 Agent 的 8 轮 TCP/UDP 交替复用、空包、多 peer、半关闭及 TCP/WebSocket 公网重置回归通过，49 项既有 Agent 测试和工作区 Clippy 通过。
- star serve 普通文件 GET 复用已有 WebDAV 流式响应，移除同步整文件读取和直接 mime_guess 依赖；保留目录页面、认证和路径约束，下载支持字节范围、ETag 与条件请求。实际文件服务慢读 128 MiB 文件的进程 RSS 增量，本次由约 128.08 MiB 降为 0.31 MiB；真实 Agent/SDK 的 TCP、WebSocket 路径分别约 0.34/0.31 MiB，均验证范围/尾部/越界响应、If-Range、304/412、HEAD、MIME、401 和越界符号链接 403。40 项既有客户端测试与工作区 Clippy 通过。
- star serve 目录中的文件、文件夹、面包屑、上级链接及上传完成跳转统一编码 URL 路径，保留斜线分隔，避免把文件名内的 #、?、% 误当作片段、查询或已有转义。实际 HTTP 文件服务先复现 5 类文件名中 3 类下载错误、特殊目录打不开及上传跳转错误；修复后中文/空格/引号/与号/加号/百分号字面量均可原样下载，嵌套页面、面包屑、上级路径和上传跳转正常。40 项既有客户端测试与工作区 Clippy 通过。
- star serve 上传复用已有 tempfile 的随机、独占创建与自动清理，移除可预测的 PID/计数器临时文件和分散手动删除；完整验证 multipart 后才原子替换目标，拒绝重复文件/目录、非法 UTF-8 和超过 4096 字节的目录字段，不再忽略表单及未知字段解析失败。真实 HTTP 先复现重复文件留下临时内容、损坏结尾仍覆盖目标、预置同名临时符号链接改写其目标；修复后上述请求正确拒绝或安全完成，截断上传、越界目录、重命名失败均无临时残留，8 路并发、失败后恢复、正常覆盖及特殊目录跳转正常。40 项既有客户端测试和工作区 Clippy 通过。
- star serve 为现有 WebDAV LocalFs 增加逐文件操作的路径约束，覆盖读写、目录、递归 COPY 和 MOVE 的两端；创建路径校验已有父目录，拒绝悬空或指向根目录外的符号链接，目录元数据读取不跟随链接。真实 HTTP 先复现 HEAD/PROPFIND 访问外部路径、PUT 改写外部文件及直接/递归 COPY 越界；修复后分别返回 403、目的父目录冲突 409 或递归项目错误 207，外部测试文件保持原样。编码路径、悬空链接、DELETE/MOVE/MKCOL 越界被阻止，普通目录操作、内部链接、下载/上传回归与 40 项既有客户端测试、工作区 Clippy 通过。此为路径检查，不宣称隔离其他本机进程并发更换路径的竞态。
- star serve 只读目录页面改为显示只读提示并隐藏上传表单，移除渲染函数未使用的根目录参数；读写模式保留上传入口。真实 HTTP 验证根目录与子目录两种模式、下载、401 认证和 9 类写请求的 405 拒绝，特殊文件名与上传跳转回归正常。23 项既有文件服务测试和客户端 Clippy 通过，仅适配既有测试的函数参数。
- UDP 双通道接收在原生数据报队列关闭后继续读取可靠通道中已排队的数据，再报告结束；修复 FIN 先被处理时丢掉尾部可靠 UDP 包、忽略截断报文的问题。实际库线路对照覆盖多个包、空包、原生与可靠混合：原实现分别丢失全部可靠负载，修复后完整交付并对截断返回 UnexpectedEof；中途取消的半包可继续拼接，长度上限仍生效。SDK TCP/UDP 转发与真实 Agent 的 8 轮端口复用回归、35 项既有隧道测试、SDK 文档测试及工作区和独立远控 Clippy 通过。
- 复用流在远端 FIN 后保留重置信号和仍可回复的半连接状态，直到本端 FIN 实际发送或明确重置；避免先移除状态后忽略迟到 RST。半关闭流继续占用连接名额，已释放全部句柄的接收结束流在准入/计数时回收。实际库先复现整体流与拆分写端在 FIN 后收到 RST 仍能写入，修复后两者返回 StreamReset；验证正常半关闭回复、两种结束顺序、主动重置、句柄释放和单名额复用。SDK/CLI 各 300 次连接失败恢复、8 次本地重置、真实 Agent TCP/UDP 与 HTTP 长度/取消/300 次坏上传回归，以及 49 项 Agent、40 项客户端、35 项隧道测试、SDK 文档测试和两处 Clippy 通过。
- 复用流写端共享本地关闭状态，成功排入 FIN 后拒绝新的普通、优先级和数据报写入并返回 BrokenPipe，反向读取仍可继续，拆分后的写端克隆保持一致。关闭发送失败或被取消时不提前记录成功，正常重复关闭不重复发送。独立实际库先复现整体/拆分流共 9 条发送路径在 shutdown 后仍报成功，修复后全部拒绝且回复保留；满队列 130 次写入后取消关闭仍可发送，重试后线路仅有一个 FIN。SDK 转发、CLI 半关闭/重连、真实 Agent 8 轮 TCP/UDP 复用、35 项隧道测试、SDK 文档测试与两处 Clippy 通过。
- star serve 的 HTTP Basic 认证方案名按 ASCII 大小写不敏感比较，修复仅接受 Basic/basic 而拒绝其他合法组合的兼容问题。真实 HTTP 枚举 32 种大小写组合：原实现仅 2 种通过，修复后全部通过；32 个错误密码及 6 类缺失/损坏认证头仍返回 401。23 项既有文件服务测试与客户端 Clippy 通过。
- star config show 复用现有 try_load 并传播读取/序列化错误，不再把损坏或无法读取的配置打印成空对象并返回成功。隔离实际 CLI 的配置和凭据路径后，对照验证缺失文件、有效配置、损坏 JSON、非法 UTF-8 和配置路径为目录五类场景：后三类读取错误由退出 0 改为 1 且 stdout 为空，缺失/有效仍正常显示，原文件均保留；CLI 构建和客户端 Clippy 通过，未改动用户真实配置。
- star p2p host 在没有显式区域时复用已保存的默认区域，修复 config set-region 对 P2P 主机创建请求不生效；显式参数仍优先，重复参数仍使用最后一个。隔离实际 CLI 并连接本地控制服务，验证保存值、前置/后置显式值、重复值与未设置五类请求；目标端口 0 仍在发起网络请求前拒绝。CLI 构建及客户端 Clippy 通过。
- P2P join 在提交邀请应答和打洞前绑定本地监听端口，避免端口已占用仍消耗对端接入机会；失败和退出由现有 socket 生命周期释放。隔离实际 CLI 先复现忙端口仍发出两次控制请求、应答时端口尚未预留；修复后忙端口直接以 1 退出且零请求，固定端口在应答前已预留，动态端口、空包和双向 UDP、信令失败释放及默认区域回归通过。客户端 Clippy 和格式检查通过。
- HTTP 代理并发转发上传和读取响应头，最终响应到达后取消剩余上传，并在未读完请求的 HTTP/1 连接上明确关闭，防止提前拒绝被完整上传阻塞；复用原响应解析与流清理，不新增后台上传任务。实际 Agent/SDK 先复现暂停上传时 413、401、200 均无法返回；修复后 TCP/WebSocket 分别验证提前响应与 1 MiB 响应体，本机约 0–7 毫秒，连续各 300 次提前响应释放名额，100/103 后仍完成 8 MiB 上传且可复用公共连接。截断上传、17 类响应头、响应长度与客户端取消、各 300 次错误上传和取消回归通过；49 项既有 Agent 测试及工作区 Clippy 通过。
- HTTP 代理复用锁文件内 Hyper 升级接口，为 HTTP/1.1 WebSocket 提供双向字节转发、半关闭、失败重置与会话审计；保留认证、子协议和重复响应头，只重建已协商的 Upgrade/Connection 字段，拒绝带正文的升级请求与无协商或异常的 101。实际 Agent/SDK 的 TCP/WebSocket 均验证服务端先发、文本/空消息/1 MiB 二进制/Ping/Pong/正常关闭、首帧与握手同包、半关闭回复、各 300 次突然断开、上游重置及 10 类握手响应。49 项既有 Agent 测试和工作区 Clippy 通过。回归中另观察到 8 MiB 突发上传偶发接收队列满重置，复跑成功但稳定性仍需后续处理；Agent 保留路径与隧道路径冲突也另行修复。
- Agent 在路径分发前按隧道域名转发请求，修复应用的 /ws、/v1/health、/v1/probe 被 Agent 自身接口截走；域名判断复用既有大小写、尾点和端口处理，并置于遥测层内。先复现 /ws 升级未到本地应用，修复后真实 Agent/SDK 的 TCP/WebSocket 均验证该路径的完整消息交互、8 个方法/路径组合转发、6 个 Agent 健康与探测请求保留、4 个离线隧道路径返回 503。49 项既有 Agent 测试与工作区 Clippy 通过。
- 2026-12-08 远程验收：构建精确提交 ab27ae4 的 Linux musl 包，通过既有发布包验收并校验摘要后部署到 http.vg 测试环境，切换前完成 SQLite 在线备份。公网验证隧道完整路径、WebSocket 源站消息和 8 MiB 上传摘要；暂停上传的提前响应在直连 Agent 正常，但被旧 Caddy 阻塞，升级到经校验的 Caddy 2.11.9 并开启 HTTP/1 双工后公网约 1.8 秒返回 413。切换曾因配置属组未保留而短暂失败，恢复服务后修正并重新验收。补充入口运维说明和中转集群/W-CDN 融合分析，明确当前无跨节点转发或自动归属迁移；突发上传队列拥塞仍未解决，单次大文件成功不代表稳定性验收。
- 可靠 DATA 增加可选的逐流额度协商：新版 Agent/CLI/SDK 在注册阶段协商，每流最多 32 个未消费帧，每消费 16 帧归还额度；旧端忽略新控制消息并继续沿用旧队列策略。复用有界通道和 Tokio Semaphore，取消排队归还额度，FIN/重置/连接关闭唤醒被阻塞的写入，UDP 不可靠数据报行为保留。原先 24 次单线程 8 MiB 突发全部重置，修复后全部通过；暂停读取时确认发送停在 32 帧而其他流/心跳继续，恢复后数据完整，四种底层队列容量均完成双向各 8 MiB。TCP/WebSocket 各重复 12 次大上传与共 7200 次提前响应均通过，端口复用、UDP 空包、WebSocket 1 MiB 消息及非法额度边界通过；沿用既有测试，工作区和独立远控 Clippy 通过。公网 KCP 在上一候选仍出现心跳超时后的 502，新额度版本的远程验收另行记录。
- 2026-12-08 逐流额度远程验收：精确提交 `17b0138` 的 Linux 包已部署到 http.vg；公网 WebSocket 与 QUIC 各连续三次 8 MiB 上传均返回 200 且摘要一致，旧客户端连接新 Agent 的完整路径、WebSocket 和 1 MiB 上传通过。KCP 同机连续两次 8 MiB 通过，但跨网上传仍因三次心跳应答超时触发重连并返回 502/503，不能据此宣称所有链路稳定。
- 区分心跳探测质量与连接存活：共享探测循环继续记录超时与缺失应答，但只有连续三个探测周期完全没有收到帧才判定失联；有序链路上排在数据后的 ACK 不再误杀仍有进展的传输，也不虚构 RTT 成功样本。实际 KCP/TLS 在双向各 175 ms 延迟下完成 8 MiB，在双向各 50 ms 延迟下同时完成两个方向各 8 MiB；无 ACK 持续收包与停止收包实验分别确认连接存活和三个静默周期后退出。现有隧道测试 35 项及客户端心跳测试 2 项通过；工作区与独立远控 Clippy 通过。公网新客户端复验另行记录，KCP 积压和吞吐仍需优化。
- W-CDN 规范仓库已有的证书续期修复已部署至纽约和英国测试节点，沿用原配置和证书目录；实际续期及受信任 HTTPS 健康检查通过。融合分析补充客户授权边界：`tenant` 元数据不能替代 Star 隧道所有权验证，内部管理接口不直接暴露给客户端；归属同步与迁移尚未实现。
- 以下阶段勾选记录表示已有实现。当前 CLI 的 P2P 失败仍需手动选择中继；直接 UDP 桥接依赖上层应用加密，完整远控与自动热切尚待后续验证和完善。

- [x] **Plan**: 完成五大技术难点梳理与 `upgrade.md` 四阶段详细架构设计
- [x] **Phase 1.1**: `star-proto` 协议扩展（`FrameType::Datagram`、`PRIORITY_HIGH`/`UNRELIABLE` 标志、心跳时间戳 `client_ts_ms` 与 `LinkStats` 前向兼容字段）
- [x] **Phase 1.2**: `star-tunnel` 链路质量估算器（`LinkMetrics`：EWMA/P50/P95/P99/Jitter/loss/黑洞检测）、优先级 QoS `Multiplexer` + Drop-Oldest Datagram 队列、QUIC BBR + 1200B MTU + DPLPMTUD + RFC 9221 Unreliable Datagram + 5s/15s 快检、TCP/QUIC/KCP 取消安全 `read_buf` 与 KCP 弱网限深调优
- [x] **Phase 1.3**: `star-tunnel` 弱网损伤仿真与回归测试（`tests/impairment.rs`：优先级插队、拥塞丢旧保新防 Bufferbloat、真实 Quinn QUIC RFC 9221 Datagram + 超 MTU 回退、抖动/P99/黑洞估算）
- [x] **Phase 1.4**: `star-agent` & `star-client` & `star-sdk` 接入（Agent QUIC 启用共享 BBR+Datagram 配置、UDP 隧道直通 `send_udp_payload`/`recv_udp_payload`、Agent `/v1/probe` 测距端点与 `client_ts_ms` 回显、Client 默认 5s RTT/P99/Jitter 主动心跳探测与连续 3 次超时黑洞快检）
- [x] **Phase 2**: `star-control` 多因子智能选点（`select_best_agent` 替代 `.next()` 盲选，综合 QUIC/KCP 能力 + 活跃负载 + P99 RTT + 心跳新鲜度）、Agent 上报 `isp`/`active_tunnels`/`avg_rtt_p99_ms`、`star-client` 新增 `--transport auto`（`QUIC → KCP → WSS` 自动降级）+ 并发 `/v1/probe` 选最低延迟节点 + 断线重刷健康端点、`star-telemetry` 新增 `record_link_snapshot` 链路质量埋点
- [x] **Phase 3**: P2P NAT 打洞信令 + 自适应轻量 FEC & Pacing
  - `star-proto`: 新增 `CandidateKind`/`PeerCandidate` 与 `ControlMessage::P2pOffer`/`P2pAnswer`/`P2pFallback`
  - `star-tunnel`: 新增 `fec.rs`（零洁净延迟、变长报文恢复的自适应 XOR 块 FEC）、`pacing.rs`（微突发令牌桶平滑与基于丢包/抖动的自适应降码率）、`p2p.rs`（轻量 STUN 地址反射、双向同步 UDP Hole Punching、`HybridDatagramPath` P2P 直连 ↔ Star Relay 毫秒级无断流热切）
  - `star-agent` & `star-control`: Agent 支持可选 `STAR_AGENT_STUN_LISTEN`/`STAR_AGENT_ADVERTISE_STUN` 运行轻量反射器并广播 `stun_url`；Control 新增受鉴权且有界（4096 会话 / 60s TTL）的 `/v1/p2p/sessions`、`/v1/p2p/sessions/{id}`、`/v1/p2p/sessions/{id}/answer` 信令接口
  - 回归验证：`star-tunnel/tests/phase3_p2p_fec.rs` + `star-control/src/p2p.rs` 单元测试全绿
- [x] **Phase 4A**: 远控端到端媒体/输入通道 + CLI P2P 加速与多节点测距闭环
  - `star-tunnel/src/media.rs`: 新增 24B 实时媒体/输入帧头（`Video`/`Audio`/`HidInput`/`Cursor`/`Telemetry`）、MTU 安全视频帧切片 `packetize_video_frame`、丢包自动双发冗余的高优 `send_hid_input`、0–33ms 极浅 `AdaptiveJitterBuffer`（超龄自动淘汰防积压）与 Motion-to-Photon 全阶段耗时统计 `PipelineTelemetry`
  - `star-client/src/p2p.rs` & `main.rs`: 新增 `star probe`（并发多节点 `/v1/probe` 测距排序表：MIN/P99/JITTER/LOSS/SCORE/能力）与 `star p2p host|join`（一键 STUN 发现 + Control 信令交换 + 双向 UDP 打洞 + 本地 UDP FEC/Pacing 桥接，可直接加速 Sunshine/Moonlight）
  - 回归验证：`star-tunnel/tests/phase4_media_pipeline.rs`（60fps I/P 帧分片 + 16.7% 丢包下 FEC 恢复 + Pacing 平滑 + 极浅抖动缓冲 + HID 高优抢占，端到端 P99 < 55ms）
- [x] **Phase 4B（独立端侧原型 `star-remote`，主仓 `Cargo.toml` 已 `exclude`，零影响主仓 `Cargo.lock` 与 musl 二进制体积门禁）**:
  - `star-remote/src/traits.rs` & `hid.rs`: 定义硬件无关抓屏/编解码/光标 Trait 与 12B 紧凑二进制 HID 编解码（键鼠绝对/相对移动、按键、滚轮、手柄）+ 256 滑窗去重器（配合高丢包双发冗余防重复注入）
  - `star-remote/src/ffmpeg_hw.rs`: 跨平台硬件编码器自动探测（macOS `h264_videotoolbox`/`hevc_videotoolbox`、Windows `nvenc`/`qsv`/`amf`、Linux `nvenc`/`vaapi`）、零 B 帧超低延迟 FFmpeg 参数生成器与 Annex-B H.264 NAL 分帧/IDR 关键帧识别
  - `star-remote/src/engine.rs` & `main.rs`: 落地 `star-remote probe-hw --show-cmd` 与 `star-remote bench`。基准使用真实 Quinn QUIC 与合成媒体、记录式 HID；编解码及渲染耗时为模型值。此前报告的 Motion-to-Photon 数字不代表物理端到端测量，当前验收范围与结果见上方日期记录。
- [x] **Phase 4C（接入 W-ID 登录系统：用户自助管理自己的机器）**:
  - `star-control/src/db.rs` & `web_machines.rs`: 新增持久化 `machines` 表（按 `owner_user_id` 强隔离，防越权 IDOR）与 W-ID 鉴权接口 `GET/POST /v1/machines`、`PATCH/DELETE /v1/machines/{id}`、`POST /v1/machines/{id}/connect`（一键下发 60s 远控唤醒邀请），以及最小权限单机令牌（仅存 SHA-256 哈希，不暴露用户 W-ID 令牌）的 `POST /v1/machines/heartbeat`
  - `star-control/web/src/pages/Machines.tsx`: W-ID 登录后顶部导航新增 `Machines` 面板，支持查看自己名下设备在线状态/硬件编码器/P99 RTT、添加绑定机器（一次性复制 `star-remote host` 启动指令）、重命名、一键远控与解绑立即吊销
  - `star-client/src/machines.rs` & `star-remote/src/host_daemon.rs`: 新增 `star machines list|add|rename|remove|connect`（复用 `star login` W-ID 登录态）与 `star-remote host --machine-token <TOK> --control <URL>` 被控守护进程（自动探测本机硬件编码器、心跳保活并自动接听主人发起的远控邀请）
  - `star-client/src/main.rs` & `tunnel.rs`: 新增 Agent-ready `--output json` 单行机器可读就绪输出与 `star quick <PORT>` 一行临时隧道入口（默认 `auto` 优先 QUIC 回退 WSS）
