# PersonalSafer EDR 实现概览

## 阶段三更新（2026-08-06）

阶段三已完成崩溃一致的事件、finding、incident、检查点、响应和恢复持久化；实现带 PID 复用保护的原生进程处置、WFP 网络隔离、文件隔离/持久化恢复边界和本地响应授权协调器。详细命令、故障矩阵和 SHA-256 见 `docs/validation/edr-storage-response-2026-08-06.md`。

自动 block 暂未启用。阶段四需先把管理端点明细、进程树目标和动作授权写入签名策略 schema，再由 Broker 内部规则链调用协调器；Renderer 仍只读。

## 阶段二更新（2026-08-06）

阶段二已完成内核与 Broker 传感器：进程生命周期、镜像/驱动加载、进程与线程句柄访问、注册表行为、MiniFilter 文件事件和 WFP 网络端点均进入 EDR V2 双优先级队列。N-API 已改为严格结构化 record 解码，不再把原始 payload 交给 TypeScript。

进程创建/退出事件现为权威生命周期来源，一秒进程快照降级为启动基线和丢失校正；事件关联使用 `PID + 创建时间`，actor 与事件头不一致时拒绝事件并降级传输能力。

本地持久化传感器已通过异步原生 worker 接入：

- Task Scheduler COM：路径、首个动作摘要、作者、principal、trigger 类型、hidden 和完整 XML SHA-256；不返回 XML 正文或脚本参数；
- WMI COM：`__EventFilter`、`__EventConsumer`、`__FilterToConsumerBinding` 的稳定标识，不返回消费者脚本正文；
- NetAPI：本地账户 SID、启用状态、Administrators/Remote Desktop Users 直接成员关系，以及 LSA 认证包配置哈希。

各本地传感器独立上报 active、degraded 或 unsupported，首次成功快照只建立基线，后续才输出新增、修改和删除 observation；失败快照不会被解释为批量删除。详细验证证据见 `docs/validation/edr-sensors-2026-08-06.md`。

日期：2026-08-06
分支：`codex/edr`
架构：本地传感器、关联规则引擎和响应协调器

## 已交付基础

- 版本化的 EDR observation、进程、策略、能力和 finding 类型。
- 以 `PID:createTimeMs` 为键的有界进程图，支持生命周期、延迟事件归属、PID 复用拒绝和父子链。
- Windows 原生进程清单、完整镜像路径和创建时间采集。
- 对新进程键执行一次性的签名、发布者、用户/会话、完整性级别和 SHA-256 富化。
- 用户可写目录执行、高风险父子进程、产品篡改、破坏性文件突发、敏感文件/网络序列和不可信联网等关联规则基础。
- 多属性规则例外、策略代际回滚/冲突拒绝和 incident 冷却。
- SYSTEM Broker 进程轮询、MiniFilter/WFP 现有事件适配器。
- observation 校验分段仓库，以及 finding、incident、进程图、响应和恢复的冗余持久化；主副本损坏可恢复，双副本或中间 journal 损坏拒绝重放。
- Broker/Renderer 的 EDR 状态、只读 findings 和策略更新接口。
- EDR 产品界面：能力健康、严重级别统计、规则模式和近期 findings。
- 产品入口不再挂载 DLP 与审计页面；Renderer preload 不暴露 DLP、代理和审计命名空间，Broker 内部执行链仍可为 EDR 提供事件。

首轮进程快照只建立基线，不产生启动误报。后续进程实例在富化前校验预期创建时间。事件到达时的快照可缩小轮询盲区。日志写入失败时 finding 仍保留在内存，并把 `finding_store` 标为 degraded。

## EDR V2 传输

阶段一新增独立于 DLP ABI 的 EDR V2 通道：

- 单一共享头定义 80 字节固定事件头、8 字节 TLV record 头、1536 字节 payload 上限和 16 条批量上限。
- 内核使用 128 条 critical 队列和 512 条 normal 队列，分别统计深度、峰值和丢弃数。
- `0x817`/`0x818` 为只读事件批量和队列统计 IOCTL，不改变旧 DLP 编号。
- N-API 对批次长度、协议版本、头部、payload、校验和和 record 边界执行整批验证；64 位字段以十进制字符串返回。
- Broker 拒绝重复/倒序事件，记录序号缺口、畸形输入和驱动 dropped，并通过 `event_transport` capability 暴露 active、degraded 或 unsupported。
- 原始 payload 不写入 finding 日志；当前仅传递事件元数据。具体传感器 record 在阶段二定义。

## 当前能力状态

| 能力 | 状态 | 依据 |
| --- | --- | --- |
| 进程快照与稳定键 | Degraded | 稳定键已实现；极短生命周期进程仍需阶段二内核事件补齐 |
| 进程身份富化 | Active | 原生身份解析器按创建时间接入新进程键 |
| EDR V2 传输 | Active/Degraded/Unsupported 动态状态 | 协议、队列、严格解码、去重和健康计数已接入 Broker |
| MiniFilter 文件适配 | 驱动事件泵连接时 Active | 现有原始文件事件适配器 |
| WFP 网络适配 | 驱动事件泵连接时 Active | 现有原始网络事件适配器 |
| 事件与 Finding 仓库 | Active，失败时 Degraded | checksum 分段、冗余原子 finding；Renderer 无删除接口 |
| 策略存储 | Active，单副本恢复时 Degraded | 双副本原子文件和结构验证 |
| 进程句柄/注入传感器 | Unsupported | 阶段二实现 Ob 回调和具体 record |
| 镜像/驱动加载传感器 | Unsupported | 阶段二实现镜像通知和易受攻击驱动清单 |
| 计划任务/WMI/账户传感器 | Unsupported | 阶段二实现 Broker 本地传感器 |
| 本地响应协调器 | Active（自动调用待阶段四接入） | 授权、幂等、恢复、PID 复用保护和管理旁路已实现并通过合同测试 |

不支持的能力会明确出现在 `edr.status`，不会展示为有效防护。确定性高置信规则只有在阶段四验证矩阵通过后才允许默认 block；其他 P0/P1 规则保持 audit。

## 验证状态

阶段一的协议、原生、摄取、engine/runtime/UI、Broker、TypeScript、Renderer、Vite、原生 Release x64、内核 Release x64、栈帧以及 DLP/M3-M4 回归均已通过。完整命令、哈希和未执行项见：

- `docs/validation/edr-v2-protocol-2026-08-06.md`

Driver Verifier、队列饱和、攻击模拟、长时间回放、VM 兼容、生产签名和生产安装包尚未执行，仍是后续发布门禁。
