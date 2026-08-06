# EDR 持久化与本地响应协调器实施计划

> **给代理执行者：** 必须使用 `superpowers:subagent-driven-development`（推荐）或 `superpowers:executing-plans` 逐项实施；每个生产改动必须先有失败测试。

**目标：** 建立崩溃一致的事件、incident、检查点、响应和恢复仓库，并交付带授权、幂等、重试、PID 复用保护及管理旁路的本地响应协调器。

**架构：** LocalSystem Broker 拥有持久化与响应状态机，Renderer 只读。原始事件按日分段并带序号/checksum，关键状态使用临时文件、flush、原子替换和冗余副本；进程动作在原生 worker 中重新验证创建时间，网络隔离由内核 WFP 执行并保留签名管理端点。

**技术栈：** TypeScript、Node.js 文件系统、N-API C++17、Windows Process API、Windows Kernel C/WFP、Node contract tests、node-gyp、WDK/MSBuild。

---

### 任务 1：冻结 incident、响应、恢复和仓库 schema

**文件：**

- 修改：`src/electron/main/modules/edr_types.ts`
- 新建测试：`scripts/test-edr-response-contract.js`

- [ ] 先写失败合同，固定 `EdrIncident`、`EdrResponseRequest`、`EdrResponseRecord`、`EdrRecoveryRecord`、`EdrCheckpoint` 和状态枚举。
- [ ] 响应状态只允许 `requested -> authorized -> executing -> succeeded|failed`，Broker 重启后的完成态使用 `recovered`；每条记录包含 `responseId`、`incidentId`、`findingId`、动作、策略代次、请求时间、尝试次数、错误码和前后状态摘要。
- [ ] 恢复记录包含归一化目标、原类型/值摘要、ACL 摘要、行为主体进程键、策略代次、finding/incident ID、目标文件身份和恢复校验状态，不允许密码、token、完整脚本或敏感注册表值正文。
- [ ] incident 固定 severity、状态、finding IDs、进程键、首次/末次时间、响应 IDs 和证据摘要；所有数组和字符串在写入前有界。
- [ ] 运行 `node scripts/test-edr-response-contract.js`，预期输出 `EDR response schema contract passed.`。
- [ ] 提交：`feat(edr): define incident and response contracts`

核心接口应固定为：

```ts
export type EdrResponseAction = 'suspend_process_tree' | 'terminate_process_tree' |
  'isolate_network' | 'quarantine_file' | 'rollback_persistence' | 'release_network'
export type EdrResponseState = 'requested' | 'authorized' | 'executing' |
  'succeeded' | 'failed' | 'recovered'

export interface EdrResponseRecord {
  schemaVersion: number
  responseId: string
  incidentId: string
  findingId: string
  action: EdrResponseAction
  state: EdrResponseState
  policyGeneration: number
  requestedAtMs: number
  updatedAtMs: number
  attempts: number
  errorCode: string
  target: Record<string, string | number | boolean>
  result: Record<string, string | number | boolean>
}
```

### 任务 2：实现带 checksum 的按日事件分段仓库

**文件：**

- 新建：`src/electron/main/modules/edr_event_store.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 新建测试：`scripts/test-edr-event-store.js`

- [ ] 先写失败测试：连续追加、日期轮换、sequence index、尾部半写、checksum 错误、重复序号、7 天/2 GB 保留和磁盘满。
- [ ] 每行保存 `{schemaVersion,sequence,timestampMs,checksum,observation}`；checksum 为去除 checksum 字段后的 UTF-8 SHA-256，单行上限 64 KiB，单段上限 256 MiB。
- [ ] 使用已打开文件描述符执行追加和 `fsyncSync`；启动只截断最后一条不完整/坏 checksum 尾记录，中间损坏必须把 `event_store` 标为 degraded 并停止重放。
- [ ] index 检查点使用 `events.index.json` 与 `events.index.backup.json`，先写临时文件、`fsyncSync`、rename，再 flush 父目录；选择序号最高且结构有效的副本。
- [ ] 普通遥测遇到 `ENOSPC` 时停止追加但保留内存状态；响应和恢复仓库不使用该分段额度。
- [ ] 将所有统一 observation 在规则计算前后按同一 sequence 写入仓库，finding 引用事件 sequence，不持久化正文。
- [ ] 运行事件仓库测试与 `test-edr-runtime.js`，然后提交：`feat(edr): add checksummed event segments`

### 任务 3：实现 incident 聚合、图检查点和保留

**文件：**

- 新建：`src/electron/main/modules/edr_incident_store.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 扩展测试：`scripts/test-edr-engine.js`、`scripts/test-edr-runtime.js`

- [ ] 先写失败测试：同规则/进程/时间窗口聚合、跨进程 finding 分离、严重度提升、90 天/500 MB 保留、主副本损坏恢复和双副本损坏拒绝。
- [ ] finding 生成后按 `ruleId + processKey + correlationKey` 聚合 incident；只允许 severity 提升，不允许降低；终态 incident 不接受无关 finding。
- [ ] 运行中进程图保存在内存，退出节点保留 24 小时；每 60 秒或 1000 次变更写有界检查点，包含不可变父链、文件身份和最后处理 sequence。
- [ ] incident、finding 和图检查点分别使用冗余原子文件；Renderer 不提供删除 incident、响应或恢复记录的 API。
- [ ] 运行 engine/runtime 测试并提交：`feat(edr): persist incidents and graph checkpoints`

### 任务 4：实现追加式响应与恢复事务仓库

**文件：**

- 新建：`src/electron/main/modules/edr_response_store.ts`
- 新建测试：`scripts/test-edr-response-store.js`

- [ ] 先写失败测试：状态迁移、重复 responseId、非法倒退、半写尾部、checksum 损坏、磁盘满、180 天保留和 Broker 重启恢复。
- [ ] `appendTransition(record)` 只接受合法前驱状态；同 `responseId + state + attempts` 重放幂等，不产生第二次动作。
- [ ] 响应 journal 与恢复 journal 分离，逐条 checksum、flush；周期快照必须在 journal 清理前原子替换成功。
- [ ] 未完成的 `authorized/executing` 在启动时返回给协调器，只有重新校验成功才继续；无法确定是否已执行的动作进入 `failed`，不得盲目重放破坏性动作。
- [ ] 磁盘满时拒绝新响应授权，但保留已有执行中状态和有界内存副本；不能删除恢复证据给普通遥测腾空间。
- [ ] 提交：`feat(edr): add durable response journal`

### 任务 5：增加原生进程实例动作

**文件：**

- 新建：`src/native/src/edr/response_executor.h`
- 新建：`src/native/src/edr/response_executor.cpp`
- 修改：`src/native/src/native_entry.cpp`
- 修改：`src/native/binding.gyp`
- 修改：`src/electron/main/modules/native_loader.ts`
- 新建测试：`scripts/test-edr-response-native.js`

- [ ] 先写失败合同和安全 smoke：不存在 PID、创建时间不符、自身/Broker/服务宿主、受保护系统进程和重复 terminate 必须安全失败或幂等。
- [ ] 原生 API 只接受 `{pid,createTimeMs,descendantKeys}`；打开每个进程后使用 `GetProcessTimes` 重新验证创建时间，误差不超过 FILETIME 到毫秒转换的 1 ms。
- [ ] suspend 通过逐线程 `SuspendThread` 执行并记录成功线程；失败时反向 `ResumeThread`。terminate 只操作已验证实例，先子后父，并返回每个实例的 Win32 结果。
- [ ] 原生调用放入 AsyncWorker；单次目标最多 256 个，总 deadline 10 秒；绝不操作当前进程、PersonalSafer Broker、维护服务或签名管理旁路实例。
- [ ] 运行原生测试和 `node-gyp rebuild --target=24.4.1 --arch=x64`，提交：`feat(edr): add guarded process response executor`

原生接口：

```ts
executeProcessAction(input: {
  action: 'suspend' | 'resume' | 'terminate'
  targets: Array<{ pid: number; createTimeMs: number }>
  deadlineMs: number
}): Promise<{ success: boolean; results: Array<{ pid: number; matched: boolean; win32Error: number }> }>
```

### 任务 6：增加 WFP 网络隔离与管理旁路协议

**文件：**

- 修改：`src/shared/edr_protocol.h`
- 新建：`src/kernel/edr/edr_response.h`
- 新建：`src/kernel/edr/edr_response.c`
- 修改：`src/kernel/driver.c`
- 修改：`src/kernel/network/ale_auth.c`
- 修改：`src/kernel/network/classification.c`
- 修改：`src/native/src/edr/event_reader.cpp` 或拆分 `response_channel.cpp`
- 修改：`src/electron/main/modules/native_loader.ts`
- 新建测试：`scripts/test-edr-network-isolation.js`

- [ ] 先写失败协议测试，固定 `0x819` 隔离设置和 `0x81A` 隔离状态只写/只读 IOCTL、协议版本、代次、启用位和最多 64 条有界旁路端点。
- [ ] 旁路只允许 DHCP、DNS、NTP、回环，以及签名 Broker 策略中明确配置的策略源、审计目标和管理域名/IP/端口；RDP、SMB、WinRM 不隐式放行。
- [ ] 内核用双缓冲快照和 generation 原子切换隔离策略；ALE connect/recv-accept 在普通网络策略前执行隔离判断，并发布 critical 裁决事件。
- [ ] 无效长度、未知协议、空管理配置和代次回滚拒绝；Broker 崩溃不清空已启用隔离。
- [ ] 驱动卸载前将隔离状态与恢复文件核对；没有持久恢复状态时不允许遗留隔离。
- [ ] 运行协议、WFP、内核 Release x64 和栈帧门禁，提交：`feat(edr): add managed network isolation`

### 任务 7：实现持久化回滚和文件隔离执行器

**文件：**

- 新建：`src/electron/main/modules/edr_recovery.ts`
- 修改：`src/electron/main/modules/edr_response_store.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 新建测试：`scripts/test-edr-recovery.js`

- [ ] 先写失败测试：注册表类型/值摘要、ACL 摘要、任务 XML hash、目标文件身份、先写恢复记录、目标漂移拒绝和不可信载荷恢复拒绝。
- [ ] 文件隔离复用 SYSTEM Broker 的受保护 quarantine 根，但使用独立 EDR catalog；移动前后校验 volume/file ID、大小、mtime 和 SHA-256，重复 responseId 返回原结果。
- [ ] 注册表或计划任务回滚必须在动作前 flush 恢复记录；只恢复签名策略允许的原状态，正文敏感值存入 ACL 受限的加密恢复 blob，不写普通 JSON 日志。
- [ ] 恢复操作重新验证目标未被第三方改写；失败保留记录并生成 `response_action` observation。
- [ ] 提交：`feat(edr): add persistence recovery executor`

### 任务 8：实现响应授权与协调状态机

**文件：**

- 新建：`src/electron/main/modules/edr_response_coordinator.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 修改：`src/electron/main/modules/broker_protocol.ts`
- 新建测试：`scripts/test-edr-response-coordinator.js`

- [ ] 先写失败测试：策略代次不符、finding/incident 不存在、capability 非 active、PID 复用、动作不兼容、管理旁路、自身保护、重复 responseId、超时、有限重试和重启恢复。
- [ ] `authorize()` 同时校验签名策略来源、当前 policyGeneration、finding 原始证据、incident 状态、规则允许动作、依赖 capability、目标实例和旁路模型；任一失败写 failed 终态且不调用执行器。
- [ ] `execute()` 先持久化 authorized/executing，再调用单一动作适配器；默认最多 3 次、指数退避且总 deadline 30 秒。terminate 前优先 suspend；每次尝试重新验证创建时间。
- [ ] Broker 只增加内部签名策略/自动规则调用路径和只读 `edr.responses` 状态；不暴露 Renderer 任意响应触发、证据删除、网络旁路修改或策略提升方法。
- [ ] 所有终态生成统一 `response_action` observation、finding/incident 审计关联和右下角提示事件。
- [ ] 提交：`feat(edr): coordinate authorized local responses`

协调器依赖必须可注入：

```ts
interface EdrResponseDependencies {
  store: EdrResponseStore
  getPolicy: () => EdrPolicy
  getIncident: (id: string) => EdrIncident | undefined
  getFinding: (id: string) => EdrFinding | undefined
  getCapabilities: () => EdrCapability[]
  execute: (record: EdrResponseRecord, signal: AbortSignal) => Promise<Record<string, unknown>>
  audit: (observation: EdrObservation) => void
}
```

### 任务 9：阶段三恢复、压力回归与中文证据

**文件：**

- 新建：`docs/validation/edr-storage-response-2026-08-06.md`
- 修改：`docs/edr-implementation-2026-08-05.md`

- [ ] 运行事件分段、incident、检查点、响应 journal、原生动作、网络隔离、恢复和协调器全部测试。
- [ ] 运行 Broker fuzz、主进程/Renderer TypeScript、Vite、原生 Release x64、内核 Release x64 和全部 DLP/M3-M4 回归。
- [ ] 故障矩阵覆盖半写尾部、checksum 损坏、双副本损坏、`ENOSPC`、重复 sequence/responseId、Broker 重启、执行超时、PID 复用和管理端点放行。
- [ ] 中文证据记录实际命令、退出码、capability、产物大小和 SHA-256；未运行的 Driver Verifier、真实网络隔离、多会话、掉电和攻击模拟明确列为未执行。
- [ ] `git diff --check` 与工作区范围检查通过后提交：`docs(edr): record storage and response validation`
