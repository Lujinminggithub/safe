# 控制台托管 Agent 基础实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 建立统一签名策略信封、LocalSystem Agent 只读查询面和去专业化客户端，使桌面进程不再注册或暴露 DLP/EDR 特权配置接口。

**Architecture:** `PersonalSaferBroker` 继续作为唯一 LocalSystem 权威主体。第一阶段新增托管策略契约和面向用户的 Agent DTO，在独立产品态 IPC 注册器中只暴露聚合状态与简化事件；旧 DLP/EDR 模块保留给 Broker 内部和安装自检，但主窗口不再注册其 IPC。控制台通信在后续独立计划中接入该契约。

**Tech Stack:** TypeScript、Electron 28、Vue 3、Pinia、Node.js crypto/fs、Windows named pipe、现有 Broker 协议与 EDR store。

---

## 阶段拆分

本规格分为四个可独立验收的实施计划：

1. **托管 Agent 基础（本计划）**：统一策略契约、只读 Broker/API、UI 收敛、旧特权 IPC 断开。
2. **设备身份与 HTTPS/mTLS**：CNG 机器密钥、注册、证书轮换、策略/事件/健康短连接。
3. **WebSocket 与远程任务**：长连接状态机、任务拉取、签名校验、幂等 journal、维护票据。
4. **离线恢复与发布矩阵**：宽限期、掉电恢复、代理兼容、主备切换、72 小时离线和安装升级。

后续计划只能复用本计划冻结的 `ManagedPolicyEnvelope`、`AgentSummary`、`UserVisibleSecurityEvent` 和 Broker 方法名，不得重新引入 Renderer 策略对象。

## 文件结构

- Create: `src/electron/main/modules/managed_policy.ts`：统一策略类型、规范化 JSON、边界验证和签名载荷。
- Create: `src/electron/main/modules/managed_policy_runtime.ts`：将统一信封投影为现有 protection/EDR 运行对象。
- Create: `src/electron/main/modules/agent_view.ts`：聚合服务状态并把 finding 转成用户可见 DTO。
- Create: `src/electron/main/ipc/product_handler_registry.ts`：产品态最小 IPC 白名单。
- Create: `src/electron/renderer/src/stores/agent.ts`：只读 Agent 状态与事件 store。
- Create: `src/electron/renderer/src/components/agent/SecurityOverview.vue`：安全概览。
- Create: `src/electron/renderer/src/components/agent/RiskEvents.vue`：简化风险事件。
- Create: `src/electron/renderer/src/components/agent/DeviceStatus.vue`：设备和连接状态。
- Modify: `src/electron/main/modules/broker_protocol.ts`：增加只读 Agent Broker 方法。
- Modify: `src/electron/main/modules/system_broker.ts`：实现只读方法并禁止返回原始策略。
- Modify: `src/electron/main/index.ts`：产品窗口只注册产品态 IPC。
- Modify: `src/electron/preload/index.ts`：只暴露 `agent`、`security` 和 `app`。
- Modify: `src/electron/renderer/src/types/global.d.ts`：删除旧专业 API 类型。
- Modify: `src/electron/renderer/src/App.vue`：切换为三个用户视图。
- Modify: `scripts/test-edr-ui-mode.js`：升级为托管客户端边界门禁。
- Create: `scripts/test-managed-policy-contract.js`：策略契约测试。
- Create: `scripts/test-agent-view-contract.js`：Broker DTO 和 IPC 白名单测试。

### Task 1: 冻结统一策略信封

**Files:**
- Create: `src/electron/main/modules/managed_policy.ts`
- Create: `scripts/test-managed-policy-contract.js`

- [ ] **Step 1: 编写失败的策略契约测试**

测试使用仓库 TypeScript 编译器把 `managed_policy.ts` 编译到临时目录，然后验证：键顺序不影响规范化载荷；数组顺序会影响载荷；拒绝错误 schema、空租户/设备、非法 generation、过期、过长有效期、未知签名算法和超过 4 MiB 的信封。

```js
const valid = {
  schemaVersion: 1,
  tenantId: 'tenant-a',
  deviceId: 'device-a',
  generation: 2,
  issuedAt: '2026-08-07T00:00:00.000Z',
  expiresAt: '2026-08-14T00:00:00.000Z',
  minimumAgentVersion: '1.0.0.1',
  agent: {}, protection: {}, detections: {}, responses: {}, management: {},
  signature: { algorithm: 'ed25519', keyId: 'tenant-key-1', value: 'c2ln' },
}
assert.equal(validateManagedPolicyEnvelope(valid, Date.parse('2026-08-08')).length, 0)
assert.equal(canonicalManagedPolicyPayload(valid), canonicalManagedPolicyPayload(reorderObjectKeys(valid)))
assert(validateManagedPolicyEnvelope({ ...valid, generation: 0 }).includes('MANAGED_POLICY_GENERATION_INVALID'))
```

- [ ] **Step 2: 运行测试并确认红灯**

Run: `node scripts/test-managed-policy-contract.js`

Expected: FAIL，错误包含 `managed_policy.ts is missing`。

- [ ] **Step 3: 实现有界类型和规范化载荷**

实现并导出以下稳定接口：

```ts
export type ManagedSignatureAlgorithm = 'ed25519' | 'rsa-sha256'

export interface ManagedPolicyEnvelope {
  schemaVersion: 1
  tenantId: string
  deviceId: string
  generation: number
  issuedAt: string
  expiresAt: string
  minimumAgentVersion: string
  agent: Record<string, unknown>
  protection: Record<string, unknown>
  detections: Record<string, unknown>
  responses: Record<string, unknown>
  management: Record<string, unknown>
  signature: { algorithm: ManagedSignatureAlgorithm; keyId: string; value: string }
}

export function canonicalManagedPolicyPayload(envelope: ManagedPolicyEnvelope): Buffer
export function validateManagedPolicyEnvelope(value: unknown, nowMs?: number): string[]
```

规范化时排除 `signature.value`，保留 `signature.algorithm` 和 `signature.keyId`；对象键递归排序，数组不排序。限制：完整 JSON 不超过 4 MiB，tenant/device/key ID 不超过 128 字符，generation 为 `1..0xffffffff`，未来签发偏差不超过 5 分钟，有效期最长 30 天。

- [ ] **Step 4: 运行契约和 TypeScript 测试**

Run: `node scripts/test-managed-policy-contract.js`

Expected: `Managed policy contract passed.`

Run: `cd src/electron && node node_modules/typescript/bin/tsc --noEmit -p tsconfig.main.json`

Expected: exit 0。

- [ ] **Step 5: 提交策略契约**

```bash
git add src/electron/main/modules/managed_policy.ts scripts/test-managed-policy-contract.js
git commit -m "feat(agent): add managed policy envelope contract"
```

### Task 2: 统一策略运行时投影

**Files:**
- Create: `src/electron/main/modules/managed_policy_runtime.ts`
- Modify: `scripts/test-managed-policy-contract.js`
- Test: `scripts/test-edr-kernel-policy-readback.js`

- [ ] **Step 1: 扩展失败测试**

增加一个包含现有 DLP protection 和 `createDefaultEdrPolicy()` 的信封，验证投影结果只返回两个内部对象，并强制三处 generation 一致：

```js
const runtime = projectManagedPolicyEnvelope(envelope)
assert.equal(runtime.generation, envelope.generation)
assert.equal(runtime.protectionPolicy.policyGeneration, envelope.generation)
assert.equal(runtime.edrPolicy.policyGeneration, envelope.generation)
assert.equal('signature' in runtime.protectionPolicy, false)
assert.equal('tenantId' in runtime.edrPolicy, false)
```

同时验证未知 `protection` 字段、缺失完整 EDR 规则包和 generation 不一致均被拒绝，不得静默使用默认规则。

- [ ] **Step 2: 运行测试并确认红灯**

Run: `node scripts/test-managed-policy-contract.js`

Expected: FAIL，错误包含 `projectManagedPolicyEnvelope is not a function`。

- [ ] **Step 3: 实现投影器**

导出明确结果类型：

```ts
export interface ManagedPolicyRuntimeProjection {
  generation: number
  protectionPolicy: any
  edrPolicy: EdrPolicy
  management: Record<string, unknown>
  agent: Record<string, unknown>
}

export function projectManagedPolicyEnvelope(
  envelope: ManagedPolicyEnvelope,
): ManagedPolicyRuntimeProjection
```

`protection` 使用 `validatePolicy`/`normalizePolicy`，`detections` 使用 `new EdrEngine({ policy }).getPolicy()`；投影前把 envelope generation 写入两个子策略，并在写入后再次比较回读 generation。不得把签名、tenantId、deviceId 或 management 私密字段传入内核。

- [ ] **Step 4: 运行策略和内核回读回归**

Run: `node scripts/test-managed-policy-contract.js`

Expected: PASS。

Run: `node scripts/test-edr-kernel-policy-readback.js`

Expected: `EDR kernel policy readback tests passed.`

- [ ] **Step 5: 提交运行时投影**

```bash
git add src/electron/main/modules/managed_policy_runtime.ts scripts/test-managed-policy-contract.js
git commit -m "feat(agent): project unified policy into local engines"
```

### Task 3: 建立用户可见 Agent DTO

**Files:**
- Create: `src/electron/main/modules/agent_view.ts`
- Create: `scripts/test-agent-view-contract.js`
- Modify: `src/electron/main/modules/broker_protocol.ts`
- Modify: `src/electron/main/modules/system_broker.ts`

- [ ] **Step 1: 编写失败的 DTO 测试**

测试 Broker 源码和编译后的纯函数，要求状态只包含用户字段，事件不泄露 `ruleId`、`evidence`、策略、传感器 ID 或原始 JSON：

```js
const summary = buildAgentSummary({
  serviceRunning: true,
  driverConnected: true,
  managementConnected: false,
  lastSyncAt: null,
  version: '1.0.0.1',
  deviceName: 'PC-01',
  findingCount: 2,
})
assert.equal(summary.state, 'protected_offline')
assert.deepEqual(Object.keys(summary).sort(), [
  'deviceName', 'eventCount', 'lastSyncAt', 'managementConnected',
  'message', 'state', 'version',
].sort())

const event = toUserVisibleSecurityEvent(finding)
assert.equal(JSON.stringify(event).includes('EDR-'), false)
assert.equal('evidence' in event, false)
```

静态断言 `BrokerMethod` 包含 `agent.summary`、`agent.events`，且 `dispatch` 对这两个方法只调用 `agent_view`。

- [ ] **Step 2: 运行测试并确认红灯**

Run: `node scripts/test-agent-view-contract.js`

Expected: FAIL，错误包含 `agent_view.ts is missing`。

- [ ] **Step 3: 实现聚合状态和事件脱敏**

```ts
export type AgentUserState =
  | 'protected' | 'protected_offline' | 'attention' | 'repair_required' | 'maintenance'

export interface AgentSummary {
  state: AgentUserState
  message: string
  managementConnected: boolean
  lastSyncAt: string | null
  deviceName: string
  version: string
  eventCount: number
}

export interface UserVisibleSecurityEvent {
  id: string
  timestamp: string
  severity: 'info' | 'warning' | 'high' | 'critical'
  title: string
  application: string
  target: string
  outcome: 'observed' | 'blocked' | 'contained' | 'failed'
}
```

规则名称通过固定类别映射转成“阻止了可疑程序行为”“保护了系统凭据”“阻止了异常持久化”等用户文案。没有匹配类别时使用“检测到需要关注的安全活动”，不回退到原始规则名。

- [ ] **Step 4: 接入 Broker 只读方法**

在 `broker_protocol.ts` 增加：

```ts
| 'agent.summary'
| 'agent.events'
```

在 `system_broker.ts` 的 `dispatch` 中限制事件数量为 `1..200`，从 EDR runtime 读取 finding 后立即映射 DTO。`agent.summary` 聚合 Broker、驱动、策略源和 finding 数量，不返回 capability、policy generation 或规则健康明细。

- [ ] **Step 5: 运行 DTO、Broker 和 EDR 回归**

Run: `node scripts/test-agent-view-contract.js`

Expected: `Agent view contract passed.`

Run: `node scripts/test-broker-protocol.js`

Expected: `Broker protocol fuzz smoke test passed.`

- [ ] **Step 6: 提交 Agent DTO**

```bash
git add src/electron/main/modules/agent_view.ts src/electron/main/modules/broker_protocol.ts src/electron/main/modules/system_broker.ts scripts/test-agent-view-contract.js
git commit -m "feat(agent): expose user-safe broker views"
```

### Task 4: 切断产品态特权 IPC

**Files:**
- Create: `src/electron/main/ipc/product_handler_registry.ts`
- Modify: `src/electron/main/index.ts`
- Modify: `src/electron/preload/index.ts`
- Modify: `src/electron/renderer/src/types/global.d.ts`
- Modify: `scripts/test-edr-ui-mode.js`

- [ ] **Step 1: 把 UI 门禁改成失败测试**

要求产品主进程导入并调用 `registerProductHandlers`，不调用旧 `registerHandlers`；preload 只包含 `agent`、`security`、`app` 三个顶层对象；类型声明不出现 `dlp`、`edr`、`audit`、`proxy`、`getPolicy`、`setPolicy`、`clearFindings`。

```js
assert(main.includes("from './ipc/product_handler_registry'"))
assert(!main.includes("from './ipc/handler_registry'"))
for (const forbidden of ['dlp:', 'edr:', 'audit:', 'proxy:', 'getPolicy:', 'setPolicy:']) {
  assert(!preload.includes(forbidden), `preload exposes ${forbidden}`)
}
```

- [ ] **Step 2: 运行门禁并确认红灯**

Run: `node scripts/test-edr-ui-mode.js`

Expected: FAIL，指出仍注册旧 handler 或暴露 `edr`。

- [ ] **Step 3: 新增最小产品态注册器**

```ts
export function registerProductHandlers(): void {
  ipcMain.on('app:close-window', (event) => {
    BrowserWindow.fromWebContents(event.sender)?.close()
  })
  ipcMain.handle('app:get-info', () => ({
    version: app.getVersion(), platform: process.platform, arch: process.arch,
  }))
  ipcMain.handle('agent:get-summary', () => requestBroker('agent.summary'))
  ipcMain.handle('agent:get-events', (_event, limit?: number) => requestBroker('agent.events', {
    limit: Math.max(1, Math.min(200, Number(limit) || 50)),
  }))
}
```

`index.ts` 只调用该注册器。旧 `handler_registry.ts` 保留但不从产品入口导入，供后续拆除和开发自检迁移使用。

- [ ] **Step 4: 收敛 preload 和全局类型**

preload 暴露：

```ts
agent: {
  getSummary: () => ipcRenderer.invoke('agent:get-summary'),
  getEvents: (limit?: number) => ipcRenderer.invoke('agent:get-events', limit),
},
security: { onAlert },
app: { getInfo, closeWindow },
```

删除 monitor、edr、dlp、proxy、audit 的 Renderer 类型。系统监控如仍需保留，必须在后续通过 Agent 聚合 DTO 重新引入，不能恢复原生监控桥直接访问。

- [ ] **Step 5: 运行 UI、Broker 和 TypeScript 门禁**

Run: `node scripts/test-edr-ui-mode.js`

Expected: `Managed client UI mode contract passed.`

Run: `cd src/electron && node node_modules/typescript/bin/tsc --noEmit -p tsconfig.main.json && node node_modules/vue-tsc/bin/vue-tsc.js --noEmit -p tsconfig.json`

Expected: exit 0。

- [ ] **Step 6: 提交 IPC 收敛**

```bash
git add src/electron/main/ipc/product_handler_registry.ts src/electron/main/index.ts src/electron/preload/index.ts src/electron/renderer/src/types/global.d.ts scripts/test-edr-ui-mode.js
git commit -m "refactor(agent): restrict renderer to read-only IPC"
```

### Task 5: 收敛客户端界面

**Files:**
- Create: `src/electron/renderer/src/stores/agent.ts`
- Create: `src/electron/renderer/src/components/agent/SecurityOverview.vue`
- Create: `src/electron/renderer/src/components/agent/RiskEvents.vue`
- Create: `src/electron/renderer/src/components/agent/DeviceStatus.vue`
- Modify: `src/electron/renderer/src/App.vue`
- Modify: `scripts/test-edr-ui-mode.js`

- [ ] **Step 1: 扩展失败的 UI 静态门禁**

断言 App 只包含 `overview | events | device` 三个视图，不出现 `EDR`、`DLP`、`Policy generation`、`Sensor capabilities`、`ruleId`、`ATT&CK`、`System health`、`Endpoint security`；三个组件只能访问 `useAgentStore`。

- [ ] **Step 2: 运行测试并确认红灯**

Run: `node scripts/test-edr-ui-mode.js`

Expected: FAIL，指出 App 仍显示 `EDR` 或 `Endpoint security`。

- [ ] **Step 3: 实现只读 Pinia store**

```ts
export const useAgentStore = defineStore('agent', {
  state: () => ({ summary: null as AgentSummary | null, events: [] as UserVisibleSecurityEvent[], loading: false, error: '' }),
  getters: {
    statusText: (state) => state.summary?.message || '正在连接安全服务',
  },
  actions: {
    async refresh() {
      if (this.loading) return
      this.loading = true
      try {
        const [summary, events] = await Promise.all([
          window.saferAPI.agent.getSummary(), window.saferAPI.agent.getEvents(50),
        ])
        this.summary = summary
        this.events = events
        this.error = ''
      } catch (error: any) {
        this.error = error?.message || '无法连接安全服务'
      } finally { this.loading = false }
    },
  },
})
```

- [ ] **Step 4: 实现三个无配置视图**

`SecurityOverview` 显示一个主状态、最近事件数量和最后同步时间；`RiskEvents` 使用紧凑表格显示时间、应用、目标和结果；`DeviceStatus` 显示设备名、Agent 版本、管理连接和最近同步。所有状态使用用户文案，不显示内部枚举原值。

App 标题栏移除 `EDR` edition 标签，页签改为“安全概览”“风险事件”“设备状态”。保留关闭按钮和主题一致的告警弹窗，不添加策略说明、帮助教程或调试字段。

- [ ] **Step 5: 运行 UI 和 Renderer 检查**

Run: `node scripts/test-edr-ui-mode.js`

Expected: `Managed client UI mode contract passed.`

Run: `cd src/electron && node node_modules/vue-tsc/bin/vue-tsc.js --noEmit -p tsconfig.json && node node_modules/vite/bin/vite.js build`

Expected: TypeScript exit 0，Vite 输出 `built`。

- [ ] **Step 6: 提交客户端收敛**

```bash
git add src/electron/renderer/src/stores/agent.ts src/electron/renderer/src/components/agent src/electron/renderer/src/App.vue scripts/test-edr-ui-mode.js
git commit -m "feat(agent): add user-focused security client"
```

### Task 6: 第一阶段集成与发布门禁

**Files:**
- Create: `docs/validation/managed-agent-foundation-2026-08-07.md`
- Test: `scripts/test-managed-policy-contract.js`
- Test: `scripts/test-agent-view-contract.js`
- Test: `scripts/test-edr-ui-mode.js`
- Test: `scripts/test-edr-*.js`

- [ ] **Step 1: 运行完整自动化门禁**

Run: `node scripts/test-managed-policy-contract.js`

Expected: PASS。

Run: `node scripts/test-agent-view-contract.js`

Expected: PASS。

Run: `Get-ChildItem scripts/test-edr-*.js | Sort-Object Name | ForEach-Object { node $_.FullName; if ($LASTEXITCODE -ne 0) { throw $_.Name } }`

Expected: 所有 EDR 测试通过，失败数为 0。

Run: `cd src/electron && node node_modules/typescript/bin/tsc --noEmit -p tsconfig.main.json && node node_modules/vue-tsc/bin/vue-tsc.js --noEmit -p tsconfig.json && node node_modules/vite/bin/vite.js build`

Expected: 两个 TypeScript 检查和 Vite 均 exit 0。

- [ ] **Step 2: 验证产品入口不包含专业 API**

对 `dist-electron/main/index.js` 和 `dist-electron/preload/index.js` 运行字符串门禁，确认 preload 不含 `getPolicy`、`setPolicy`、`driver.load`、`quarantine`、`proxy:start`，产品 main 不导入旧 handler registry。

Run: `node scripts/test-edr-ui-mode.js`

Expected: PASS，并打印只读产品边界结果。

- [ ] **Step 3: 编写验证记录**

在验证文档中记录：提交哈希、测试命令、通过数量、构建产物哈希、尚未实现的设备注册/HTTPS/WebSocket 阶段，以及必须在 VM 执行的 LocalSystem 和安装升级项目。不得把未运行的 VM 项目标记为通过。

- [ ] **Step 4: 构建测试安装包**

Run: `cmd /c build-exe.cmd`

Expected: `EXE BUILD SUCCEEDED`，输出 `dist/PersonalSafer Setup 1.0.0.1.exe`。

Run: `Get-FileHash 'dist/PersonalSafer Setup 1.0.0.1.exe' -Algorithm SHA256`

Expected: 返回非空 SHA-256。

- [ ] **Step 5: 提交验证记录**

```bash
git add docs/validation/managed-agent-foundation-2026-08-07.md
git commit -m "docs: record managed agent foundation validation"
```

## 第一阶段完成条件

- 主窗口不注册旧 `handler_registry.ts`；
- Renderer 无法读取或修改策略、规则、驱动、隔离、代理和审计配置；
- 客户端不显示 DLP/EDR 专业术语、规则 ID、策略代次或传感器明细；
- LocalSystem Broker 提供稳定的 `agent.summary` 和 `agent.events` 用户 DTO；
- 统一策略信封可规范化、严格验证并投影到现有两套本地引擎；
- 现有 EDR P0/P1、响应、存储、驱动策略回读和安装维护测试无回归；
- 生成可供 VM 验收的安装包，并明确设备身份和控制台通信尚属后续阶段。
