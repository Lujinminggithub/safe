# 里程碑 3：身份、通道与策略闭环

状态：开发中

## 2026-07-29 已完成

- [x] 增加 Windows 进程身份解析器，直接读取目标进程的用户 SID、启用组 SID、会话 ID、完整性级别、映像路径、Authenticode 信任状态、签名发布者和映像 SHA-256。
- [x] 身份解析失败显式返回 `stage/errorCode`，不使用 broker 身份或模拟数据代替目标进程身份。
- [x] 增加身份缓存，并使用期望进程名检测 PID 重用。
- [x] 增加版本化统一规则模型：主体、内容分类、最低分类级别、通道、方向、优先级和 allow/audit/block/quarantine 动作。
- [x] 统一规则已接入异步文件内容裁决；内容分类按文件身份持久缓存，最终动作按每次请求的进程主体重新计算，不跨主体复用动作。
- [x] 文件审计证据包含已解析的进程身份摘要。
- [x] DLP 页面提供统一规则编辑器。
- [x] `GLOBALROOT\Device\HarddiskVolumeX` 文件路径通过系统卷映射转为 DOS 盘符路径后展示。

## 后续范围

## 2026-07-29 P1 implementation closure

- [x] Unified identity rules are evaluated for HTTP, HTTPS CONNECT, HTTP/2 requests and WebSocket directions. Socket identity is cached only after a successful TCP owner lookup; multiplexed connections retry unresolved ownership.
- [x] SID-to-account and AD group names use `LookupAccountSidW` with a persistent, verified 24-hour offline cache. Failed lookups never invent a group name.
- [x] USB storage enumeration returns the device instance, parent USB instance, VID/PID and serial number. The policy supports all three whitelist forms and native device-node disable.
- [x] Clipboard text, image and `CF_HDROP` file controls are implemented. Clipboard files use the same document/OCR scanner and sequence-checked clearing prevents deleting newer clipboard data.
- [x] Print jobs are audited and can be cancelled. When the spooler exposes an accessible source document path it is content/OCR scanned; otherwise the event records `content-unavailable` and policy may fail closed.
- [x] Screenshot shortcuts are controlled per interactive session and evaluated with foreground-process identity. Registered shortcuts and failures are visible in endpoint status.
- [x] Registry target key/value audit and pre-write blocking run in the existing `CmRegisterCallbackEx` kernel callback and emit `[regmgr]` DebugView evidence.
- [x] Mixed VMware drag batches use an independent CPU-sized scan pool. A blocked/failed file cannot cancel later files, and queue wait plus every per-file verdict is logged.
- [x] 新增 `im` 和 `cloud_drive` 通道。MiniFilter 对配置的微信、QQ、网盘进程执行 outbound READ 挂起裁决，broker 使用签名、发布者、用户和统一规则决定动作。
- [x] 已知 OneDrive、Dropbox、iCloud、坚果云和百度网盘目录可自动发现，自定义同步目录经 DOS 到 NT 设备路径转换后下发内核。
- [x] 内容分类缓存按策略代次、路径、大小和修改时间持久化；并发首次读取只共享内容证据，身份动作保持隔离。
- [x] IM/网盘证书固定、QUIC 和私有协议提供显式 WFP 全网络阻断兜底开关，默认关闭以避免无策略启用时中断业务。
- [x] 文件与网络阻断统一使用右下角提示和持久审计，包含应用、用户、DOS 路径/网络目标、策略原因和发布者。

- [ ] 将统一规则接入网络、USB 设备、打印、剪贴板、截屏和注册表执行链。
- [ ] USB 设备实例、VID/PID/序列号白名单和设备级阻断。
- [ ] 打印内容提供程序和打印任务阻断。
- [ ] 通用剪贴板文本/文件内容提供程序。
- [ ] 截屏控制与可解释事件。
- [ ] 注册表规则、目标值审计和阻断闭环。
- [ ] AD 组名称解析及域控制器不可用缓存策略；当前规则使用令牌中真实组 SID。
