# PersonalSafer EDR P0/P1 规则包与响应接入实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox tracking and every production change starts with a failing test.

**目标：** 完整实现提案中的 13 条 P0 规则和 11 个 P1 规则族，把签名策略、规则引擎、Broker 本地响应协调器、内核同步裁决及用户提示连成可审计、可回滚的闭环。

**架构：** 内核只执行确定、定长、无用户态等待的 P0 原子裁决；LocalSystem Broker 负责身份富化、进程图、窗口/序列关联、例外判断和异步响应。规则是否阻断、允许的动作、目标边界及管理旁路均来自经验证的签名策略。Renderer 仅查询状态、incident 和响应结果，不能发起处置。

**技术栈：** Windows Kernel C、MiniFilter、WFP、N-API C++17、Electron/TypeScript、Vue 3、Node.js 合同测试、node-gyp、WDK/MSBuild。

---

## 发布不变量

- P0/P1 finding 必须包含行为主体、用户、稳定进程键、父链、镜像签名/哈希、目标、规则版本、证据、裁决、例外 ID 和响应结果。
- 默认阻断仅限：非授权凭据进程访问、恢复抑制、不可信/已知脆弱驱动加载、PersonalSafer/安全控制篡改、完整满足高风险条件的持久化操作。
- `EDR-PROC-001/002/003`、`EDR-MEM-001`、`EDR-RANSOM-001` 及全部 P1 首发默认 `audit`；通过原子攻击和良性兼容矩阵后才能按规则独立提升。
- 规则不能仅凭文件名、单个路径片段、单个目标端口、签名存在或进程 PID 放行/阻断。
- 无效、回滚或双副本损坏的策略不得替换最后一个有效代次；传感器 degraded 时关联规则降级审计，不能伪装为有效阻断。
- Broker 不可用时，仅已下发的确定性内核 P0 按签名策略的失败模式继续；异步关联响应停止授权。
- 网络隔离必须保留显式管理端点、DHCP、DNS、NTP 和回环；RDP、SMB、WinRM 不属于隐式旁路。
- 任何响应在执行前都重新验证策略代次、finding/incident、能力状态、PID 创建时间、目标边界和自保护；所有终态写审计并复用同一 incident ID。

### 任务 1：扩展并冻结签名 EDR 策略合同

**文件：**

- 修改：`src/electron/main/modules/edr_types.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 修改：`src/electron/main/modules/edr_store.ts`
- 修改：`src/electron/main/modules/edr_response_coordinator.ts`
- 新建：`scripts/test-edr-policy-contract.js`
- 扩展：`scripts/test-edr-response-coordinator.js`

- [x] 先写失败合同，固定规则版本、传感器依赖、响应授权、失败模式、例外范围、管理端点和有界进程树目标。
- [x] `EdrPolicy` 增加 `rulePackVersion`、`issuedAtMs`、`expiresAtMs`、`managementEndpoints` 和 `responseAuthorization`；所有数组、字符串、端口、CIDR、TTL、代次及动作组合严格限界。
- [x] `EdrRuleConfig` 增加 `version`、`requiredCapabilities`、`failureMode`、`authorizedActions` 和规则专属阈值；阻断模式必须同时满足规则支持、动作授权和能力要求。
- [x] 例外必须至少组合两个独立属性，并支持用户 SID、会话、父/子路径与签名、文件哈希、命令谓词、目标族、有效期和例外 ID；拒绝仅文件名例外。
- [x] 管理端点在策略验证阶段规范化为 IP family、address、prefix、protocol、port；域名只能由 Broker 解析后生成有到期时间的签名派生策略，不能直接传给内核。
- [x] 协调器不再根据 finding 的粗粒度 `response` 推断授权，而是验证当前规则的 `authorizedActions`、目标约束和策略代次。
- [x] 运行 `node scripts/test-edr-policy-contract.js`、`node scripts/test-edr-response-coordinator.js`，提交：`feat(edr): authorize rule responses in signed policy`

### 任务 2：建立完整规则目录、默认值与规则健康状态

**文件：**

- 新建：`src/electron/main/modules/edr_rule_catalog.ts`
- 新建：`src/electron/main/modules/edr_rule_health.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 修改：`src/electron/main/modules/edr_types.ts`
- 新建：`scripts/test-edr-rule-catalog.js`

- [x] 先写失败测试，断言 13 条 P0 和 11 个 P1 规则族全部存在、ID 唯一、版本非零、ATT&CK 映射完整、默认模式与响应符合发布不变量。
- [x] 将规则元数据从引擎移到不可变目录；规则目录包含规则名称、严重度、阶段、所需传感器、同步/异步类型、默认模式、允许动作和证据字段。
- [x] 固定初始默认窗口：勒索 10 秒/20 个不同文件/至少 3 个目录；脚本链 60 秒；归档外泄 10 分钟；远程执行 5 分钟；C2 周期观察 30 分钟；incident cooldown 30 秒。
- [x] 规则健康状态区分 `active/degraded/unsupported/disabled`，并记录缺失传感器、最近评估、匹配数、例外数、响应成功/失败及策略版本。
- [x] 缺少传感器的规则必须显示 `unsupported` 或 `degraded`，不能继续报告完整防护。
- [x] 运行规则目录、engine、runtime、UI 状态测试，提交：`feat(edr): add complete p0 p1 rule catalog`

### 任务 3：修复稳定身份、父链和异步事件归属

**文件：**

- 修改：`src/native/src/edr/process_sensor.cpp`
- 修改：`src/native/src/edr/process_sensor.h`
- 修改：`src/electron/main/modules/edr_ingestion.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 扩展：`scripts/test-edr-process-sensor.js`
- 扩展：`scripts/test-edr-ingestion.js`
- 扩展：`scripts/test-edr-engine.js`

- [x] 先写 PID 复用失败测试：原生身份解析必须验证调用方给出的创建时间；异步内容扫描必须保留产生请求时的进程键；轮询不得清除已经由内核确认的父链。
- [x] 原生 resolver 在打开进程后读取 `GetProcessTimes`，与 expected create time 不一致时返回显式 mismatch，不缓存新 PID 的身份。
- [x] 所有延迟内容扫描工作携带原始 `processKey`，完成时不得按当前 PID 重新归属。
- [x] 父链只在更强证据到达时更新；轮询只校正状态，不把已确认父链降为空。
- [x] 网络外部性优先使用已解析 remote IP；带私网 IP 的 FQDN、回环、链路本地和组织 CIDR 不得判定为外部。
- [x] 运行 process、ingestion、engine、runtime 测试和原生 Release 构建，提交：`fix(edr): preserve process identity across delayed events`

### 任务 4：实现进程执行与脚本链 P0 规则

**文件：**

- 新建：`src/electron/main/modules/edr_rules/process_rules.ts`
- 新建：`src/electron/main/modules/edr_command_line.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 新建：`scripts/test-edr-p0-process-rules.js`

- [x] 先为 `EDR-PROC-001/002/003` 写逐条正例、反例、PID 复用、父链缺失和例外优先级测试。
- [x] `PROC-001` 联合用户可写来源、签名/哈希、父链、落地来源和安装事务，不能仅以 Temp/Downloads 判定。
- [x] `PROC-002` 对 Office、浏览器、PDF、邮件、IM、压缩工具到脚本宿主/LOLBin/落地 executable 建立精确父子和命令谓词。
- [x] `PROC-003` 对编码、隐藏、非交互、下载和内存执行 token 做规范化解析，并在 60 秒内关联网络、文件、镜像或子进程效果。
- [x] 三条规则默认 audit；高置信 `PROC-003` 可在签名策略授权后请求暂停进程树和网络隔离。
- [x] 提交：`feat(edr): implement p0 process execution rules`

### 任务 5：实现注入与凭据访问 P0 规则及内核原子裁决

**文件：**

- 新建：`src/electron/main/modules/edr_rules/credential_rules.ts`
- 修改：`src/kernel/edr/edr_sensors.c`
- 修改：`src/kernel/edr/edr_sensors.h`
- 修改：`src/shared/edr_protocol.h`
- 修改：`src/native/src/edr/event_reader.cpp`
- 修改：`src/electron/main/modules/edr_ingestion.ts`
- 新建：`scripts/test-edr-p0-credential-rules.js`
- 扩展：`scripts/test-edr-sensor-contract.js`

- [x] 先写 `EDR-MEM-001`、`EDR-CRED-001/002` 的权限位、目标身份、签名例外和审计/阻断结果测试。
- [x] 内核 Ob 回调对 VM write/operation、create-thread、duplicate-handle 和凭据进程危险权限发布定长事件，现有 image sensor 覆盖可执行映像装载；`CRED-001` 在已激活策略下同步剥离权限。
- [x] 规范化 SAM/SECURITY/SYSTEM/LSA/DPAPI、hive save/export、shadow-copy 凭据路径，`CRED-002` 只在备份身份、窗口和目的地同时匹配时例外。
- [x] `MEM-001` 默认 audit；`CRED-001/002` 高置信默认 block，并保留 Microsoft/安全产品 signer + 受保护安装路径 + 服务 SID 的三属性例外。
- [x] 运行协议、传感器、规则测试和 WDK 栈门禁，提交：`feat(edr): enforce credential access guards`

### 任务 6：实现服务、驱动、注册表与产品篡改 P0 规则

**文件：**

- 新建：`src/electron/main/modules/edr_rules/persistence_rules.ts`
- 新建：`src/electron/main/modules/edr_registry_normalizer.ts`
- 修改：`src/kernel/edr/edr_sensors.c`
- 修改：`src/kernel/registry/registry_guard.c`
- 修改：`src/electron/main/modules/edr_local_sensors.ts`
- 新建：`scripts/test-edr-p0-persistence-rules.js`
- 新建：`scripts/test-edr-registry-normalizer.js`

- [x] 先写 `EDR-PERSIST-001/002/003`、`EDR-DEF-001`、`EDR-DRV-001` 的注册表别名、WOW64、用户 SID、服务事务和维护挑战测试。
- [x] 归一化 Services、Run/RunOnce、Winlogon、IFEO、SilentProcessExit、AppInit/AppCert、Active Setup、认证包、COM/CLSID、协议和文件关联族。
- [x] 服务/驱动规则联合 image path、start/account、可写性、catalog/signature、脆弱驱动哈希和签名安装事务；不能仅按服务名判断。
- [x] 高风险持久化与产品篡改在内核执行精确目标同步拒绝；一般 Run 项保持 audit，完整高风险谓词才允许 block。
- [x] 维护旁路必须是短 TTL、绑定操作/目标/策略代次的签名挑战，不能以管理员身份或进程名替代。
- [x] 运行规则、注册表、Broker 协议、内核构建和栈门禁，提交：`feat(edr): enforce persistence and tamper guards`

### 任务 7：实现勒索与恢复抑制 P0 规则

**文件：**

- 新建：`src/electron/main/modules/edr_rules/ransomware_rules.ts`
- 新建：`src/electron/main/modules/edr_rate_window.ts`
- 修改：`src/kernel/minifilter/file_guard.c`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 新建：`scripts/test-edr-p0-ransomware-rules.js`

- [ ] 先写 `EDR-RANSOM-001/002` 的窗口边界、不同目录、重复文件、rename/delete/write、扩展变化、替换模式、备份/同步基线和恢复命令测试。
- [ ] `RANSOM-001` 状态在 Broker 有界维护，达到默认 10 秒/20 文件/3 目录并带扩展或替换证据时产生 critical finding；默认 audit。
- [ ] `RANSOM-002` 对卷影副本、catalog、恢复环境、备份/恢复服务禁用做确定性匹配并默认拒绝触发操作。
- [ ] 策略授权后，`RANSOM-001` 依次请求暂停树、拒绝进一步写入、隔离最新 payload 和可选网络隔离；任一步失败均记录并保持可恢复状态。
- [ ] 提交：`feat(edr): implement ransomware and recovery guards`

### 任务 8：实现 P1 持久化、模块、脚本与凭据规则族

**文件：**

- 新建：`src/electron/main/modules/edr_rules/p1_host_rules.ts`
- 修改：`src/electron/main/modules/edr_local_sensors.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 新建：`scripts/test-edr-p1-host-rules.js`

- [ ] 先写计划任务、WMI 永久订阅、DLL 侧载、脚本/宏、浏览器/DPAPI 凭据、账户/组变化和持久化清单漂移的正反例。
- [ ] Task 关联 action/author/principal/trigger/hidden/actor；WMI 联结 filter/consumer/binding，快照失败不得解释为批量删除。
- [ ] DLL 规则联合可信宿主、不可信模块、目录来源、publisher 不匹配和已知易受攻击宿主模式。
- [ ] 脚本/宏接收本地 AMSI provider 边界元数据，provider 缺失时显示 unsupported，不能授权阻断。
- [ ] 浏览器/DPAPI 和账户变化按 locally authoritative 范围决定 audit 或 deny；所有 P1 默认 audit。
- [ ] 签名基线覆盖服务、驱动、autorun、COM、Office add-in、浏览器扩展及防火墙规则，漂移必须关联行为主体。
- [ ] 提交：`feat(edr): implement p1 host behavior rules`

### 任务 9：实现 P1 横向移动、外泄、C2 与批量收集规则族

**文件：**

- 新建：`src/electron/main/modules/edr_rules/p1_sequence_rules.ts`
- 新建：`src/electron/main/modules/edr_network_profile.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 修改：`src/electron/main/modules/edr_ingestion.ts`
- 新建：`scripts/test-edr-p1-sequence-rules.js`

- [ ] 先写远程服务/WMI/WinRM/任务/RDP/监听器、敏感读取到归档外泄、C2 周期/新颖度/DoH/QUIC 和批量发现收集测试。
- [ ] 横向移动在 5 分钟窗口按主体树和远端主机关联多信号，单一管理员 SMB/RDP 保持 audit。
- [ ] 归档外泄在 10 分钟窗口关联敏感读取、归档创建和浏览器/IM/云盘/外部流，复用 DLP 阻断结果并加入同一 incident。
- [ ] C2 使用有界本地 destination profile，组合稀有进程、周期、域/IP 新颖度、代理绕过、DoH/QUIC 回退和下载，不依赖云信誉。
- [ ] 批量发现覆盖凭据、浏览器、SSH、云 token、源码、文档以及主机/域发现命令，随后归档/联网时提升严重度。
- [ ] 提交：`feat(edr): implement p1 network sequence rules`

### 任务 10：将规则 finding 安全接入 Broker 响应协调器

**文件：**

- 新建：`src/electron/main/modules/edr_response_adapter.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 修改：`src/electron/main/modules/edr_incident_store.ts`
- 扩展：`scripts/test-edr-response-coordinator.js`
- 新建：`scripts/test-edr-response-integration.js`

- [ ] 先写端到端失败测试：finding -> incident -> 授权 -> 执行 -> 审计/提示，以及策略代次变化、能力 degraded、PID 复用、自保护、管理旁路缺失和 Broker 重启。
- [ ] 仅 Broker 内部事件链可创建 `rule_engine` 请求；Broker 公共协议和 Renderer preload 不增加任意响应方法。
- [ ] 从进程图冻结最多 256 个、带创建时间的后代目标；执行前原生层再次验证，先 suspend 后 terminate。
- [ ] 实现 quarantine、持久化 rollback、network isolate/release 和内核 deny 结果适配；失败重试最多 3 次，总 deadline 30 秒。
- [ ] 同一 finding/action 使用确定性 `responseId`，重复事件和重启不能重复破坏性动作。
- [ ] 所有成功、失败、恢复产生统一右下角提示和审计，包含应用、用户、DOS 路径、规则、目标域名、incident/response ID；限频聚合避免弹窗风暴。
- [ ] 提交：`feat(edr): connect rule findings to local response coordinator`

### 任务 11：实现管理端点解析、隔离恢复和响应闭环

**文件：**

- 新建：`src/electron/main/modules/edr_management_endpoints.ts`
- 修改：`src/electron/main/modules/edr_response_adapter.ts`
- 修改：`src/electron/main/modules/edr_recovery.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 扩展：`scripts/test-edr-network-isolation.js`
- 新建：`scripts/test-edr-management-endpoints.js`

- [ ] 先写 DNS 多地址、TTL 到期、策略换代、IPv4/IPv6、端口/协议、解析失败和双副本恢复测试。
- [ ] Broker 将签名域名解析为有界 IP 端点，保留来源、TTL、策略代次和解析时间；过期端点不能静默继续授权。
- [ ] 应用隔离前先持久化恢复记录，再将代次递增的快照下发内核；应用后回读状态并核对 generation。
- [ ] Broker/服务重启、升级和卸载必须读取恢复记录并显式 release；无恢复证据时不遗留隔离，也不猜测旧策略。
- [ ] 真实驱动测试验证管理端点可达而普通 IPv4/IPv6 流被拒绝，隔离裁决产生 critical 事件。
- [ ] 提交：`feat(edr): preserve signed management access during isolation`

### 任务 12：定义 P2 本地 provider 接口与扩展边界

**文件：**

- 新建：`src/electron/main/modules/edr_provider.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 修改：`src/electron/main/modules/edr_types.ts`
- 新建：`scripts/test-edr-provider-contract.js`

- [ ] 先写 `reputation`、`memory_scan`、`detonation`、`fleet_prevalence` provider 合同、deadline、隐私分类、签名和缺失 provider 测试。
- [ ] 请求包含 schema、进程/文件身份、证据摘要、deadline、隐私分类和策略代次；结果包含 provider 身份、verdict、confidence、证据引用、expiry 和 signature。
- [ ] 默认不安装 provider；缺失时 capability 为 `unsupported`，超时/无效签名为 degraded，任何 unsupported/degraded 结果不得授权阻断。
- [ ] 不建设云信誉、组织级 prevalence、上传、远程编排或沙箱基础设施。
- [ ] 提交：`feat(edr): define local p2 provider boundaries`

### 任务 13：补齐只读态势界面、中文文档和验证矩阵

**文件：**

- 修改：`src/electron/renderer/src/views/EdrView.vue`
- 修改：`src/electron/main/ipc/handler_registry.ts`
- 修改：`src/electron/preload/index.ts`
- 修改：`docs/edr-implementation-2026-08-05.md`
- 新建：`docs/validation/edr-p0-p1-rules-2026-08-06.md`
- 新建：`scripts/test-edr-rule-matrix.js`
- 扩展：`scripts/test-edr-ui-mode.js`

- [ ] 先写 UI/IPC 合同：规则健康、模式、版本、最近 finding/incident/response、缺失能力和降级原因只读展示；DLP/审计页面继续隐藏。
- [ ] 不暴露删除证据、任意处置、修改例外、关闭自保护或绕过管理端点的 Renderer API。
- [ ] 为每条 P0/P1 生成正例、反例、例外、传感器降级、策略回滚、响应/恢复断言矩阵。
- [ ] 运行全部 `scripts/test-edr-*.js`、DLP 回归、主进程/Renderer TypeScript、Vite、node-gyp Release 和内核 Release 构建。
- [ ] 在隔离 VM 执行 Driver Verifier、进程/注册表/文件/WFP 风暴、Broker 中断、磁盘满、掉电、升级/卸载、Windows Update/Office/浏览器/安装器/开发工具/备份/同步/IM/网盘兼容矩阵。
- [ ] 记录 callback p50/p95/p99、nonpaged pool、Broker CPU、图内存/万进程、日志写放大和事件丢失；定义压力范围内 critical event loss 必须为零。
- [ ] 所有未执行真实环境项目明确标为未验收，不能因单元测试通过而提升为默认阻断。
- [ ] 提交：`docs(edr): record p0 p1 rule validation matrix`

## 完成标准

- 13 条 P0、11 个 P1 规则族均有稳定 ID、版本、ATT&CK 映射、正反例、例外与能力健康状态。
- 五类确定性规则按默认策略阻断；其余规则严格保持 audit，除非对应原子攻击与良性兼容矩阵均已通过并由新签名策略单独提升。
- 本地响应具备授权、幂等、PID 复用保护、管理旁路、恢复记录、重试上限、用户提示和审计闭环。
- P2 四类 provider 仅提供本地安全接口，并诚实报告 `unsupported`；仓库中不存在云端或沙箱基础设施占位实现。
- 全量自动化、TypeScript、Renderer、原生和内核构建通过；真实环境矩阵结果及产物 SHA-256 写入中文验证记录。
