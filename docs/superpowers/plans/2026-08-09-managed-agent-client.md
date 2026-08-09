# PersonalSafer Managed Agent and Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect `PersonalSaferBroker` to the management control plane and replace the desktop UI with the approved system-information and liquid-scan experience.

**Architecture:** `PersonalSaferBroker` remains the only LocalSystem authority and owns enrollment, credentials, HTTPS/WSS transport, policy application, events, tasks, and scan state. Renderer receives only read-only user views and structured local scan commands through the existing broker authorization layer.

**Tech Stack:** Electron 28, Vue 3, TypeScript, Node HTTPS/WebSocket APIs, Windows CNG native adapter, existing Broker protocol, native malware scanner, contract scripts.

---

### Task 1: Freeze Agent management and scan-view contracts

**Files:**
- Create: `src/electron/main/modules/management_protocol.ts`
- Create: `scripts/test-management-protocol.js`
- Modify: `src/electron/main/modules/broker_protocol.ts`
- Modify: `src/electron/main/modules/broker_authorization.ts`

- [ ] Write contract tests for bounded hello, policy notifications, task notifications, health, event ACK, task results, and scan progress.

```js
const protocol = readFileSync(join(root, 'src/electron/main/modules/management_protocol.ts'), 'utf8')
for (const type of ['hello', 'heartbeat', 'policy_available', 'task_available']) assert(protocol.includes(`'${type}'`))
assert(!protocol.includes("type: 'command'"), 'management protocol exposes arbitrary command execution')
```

- [ ] Define structured methods `agent.management.status`, `malware.scan.start`, `malware.scan.pause`, `malware.scan.resume`, `malware.scan.cancel`, and read-only scan task views.

```ts
export interface ManagementStatusView {
  configured: boolean
  connected: boolean
  lastSyncAt: string | null
  lastErrorCode: string | null
}
```

- [ ] Verify ordinary users cannot invoke policy, certificate, task-response, driver, maintenance, or arbitrary management methods.
- [ ] Run: bundled Node `scripts/test-management-protocol.js` and `scripts/test-broker-authorization.js`; expected: both pass.
- [ ] Commit: `git commit -m "feat(agent): freeze managed endpoint contracts"`.

### Task 2: Add device identity, enrollment, and protected registration state

**Files:**
- Create: `src/electron/main/modules/device_identity.ts`
- Create: `src/electron/main/modules/agent_enrollment.ts`
- Create: `src/native/src/broker/device_identity.cpp`
- Create: `src/native/src/broker/device_identity.h`
- Modify: `src/native/src/native_entry.cpp`
- Create: `scripts/test-agent-enrollment.js`

- [ ] Write tests for one-time enrollment, CNG key identity, atomic state, certificate rotation, and token redaction.

```js
assert(identity.includes('nonExportable: true'), 'device identity is exportable')
assert(enrollment.includes('redactEnrollmentToken'), 'enrollment token is not redacted')
assert(enrollment.includes('atomicWrite'), 'registration state is not atomic')
```

- [ ] Generate a non-exportable machine key through CNG and expose only CSR/sign/metadata operations to Broker.

```ts
export interface DeviceIdentityAdapter {
  ensureKey(keyName: string): Promise<{ keyId: string; publicKeySpki: string }>
  createCsr(keyId: string, subject: { installId: string }): Promise<string>
  sign(keyId: string, digest: Uint8Array): Promise<Uint8Array>
}
```

- [ ] Store device ID, certificate chain, trust roots, key IDs, and endpoints under protected ProgramData storage.
- [ ] Run: enrollment contract test and native build; expected: private key export is absent and redaction assertions pass.
- [ ] Commit: `git commit -m "feat(agent): enroll devices with protected identity"`.

### Task 3: Implement HTTPS policy, health, event, task, and certificate channels

**Files:**
- Create: `src/electron/main/modules/management_http.ts`
- Create: `src/electron/main/modules/management_queue.ts`
- Create: `src/electron/main/modules/management_tasks.ts`
- Modify: `src/electron/main/modules/managed_policy_runtime.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Create: `scripts/test-management-http.js`

- [ ] Write tests for ETag, mTLS identity, signed policy verification, rollback rejection, ACK queues, task idempotency, and bounded retries.

```js
assert(http.includes("'if-none-match'"), 'policy pull omits ETag')
assert(http.includes('clientCert'), 'management transport omits device certificate')
assert(queue.includes('acknowledgeThrough'), 'event queue lacks explicit ACK release')
assert(tasks.includes('idempotency'), 'task execution is not idempotent')
```

- [ ] Replace the legacy bearer-capable central poll path with device-certificate Agent routes while preserving loopback test support.

```ts
export interface ManagementHttpOptions {
  baseUrl: string
  ca: Buffer
  clientCert: Buffer
  signRequest: (digest: Uint8Array) => Promise<Uint8Array>
  requestTimeoutMs: number
}
```

- [ ] Apply policies through candidate validation, native application, readback, and atomic activation.
- [ ] Persist event sequence, ACK cursor, task idempotency results, and unfinished responses across Broker restart.
- [ ] Run management HTTP, policy contract, and broker protocol tests; expected: all pass.
- [ ] Commit: `git commit -m "feat(agent): synchronize managed endpoint state"`.

### Task 4: Implement the WSS notification client and connection state machine

**Files:**
- Create: `src/electron/main/modules/management_control.ts`
- Create: `src/electron/main/modules/management_backoff.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Modify: `src/electron/main/modules/agent_view.ts`
- Create: `scripts/test-management-control.js`

- [ ] Write tests for hello, heartbeat, policy/task notification, duplicate message, sleep resume, endpoint failover, and Redis-notification loss.

```ts
test('notification loss is repaired by the HTTPS poll timer', async () => {
  gateway.disconnect()
  clock.tick(30_000)
  assert.equal(http.policyPulls, 1)
  assert.equal(http.taskPulls, 1)
})
```

- [ ] Use WSS only as a notification trigger; every policy and task remains an HTTPS authoritative pull.

```ts
function onControlMessage(message: ControlMessage): void {
  if (message.type === 'policy_available') schedulePolicyPull()
  if (message.type === 'task_available') scheduleTaskPull()
}
```

- [ ] Persist no session secret in Renderer and expose only connected, last-sync, and simplified error state.
- [ ] Run: bundled Node `scripts/test-management-control.js`; expected: deterministic fake-clock reconnect tests pass.
- [ ] Commit: `git commit -m "feat(agent): add resilient management control channel"`.

### Task 5: Expose real scan progress and resumable task state

**Files:**
- Modify: `src/electron/main/modules/malware_types.ts`
- Modify: `src/electron/main/modules/malware_scan_store.ts`
- Modify: `src/electron/main/modules/malware_scan_coordinator.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Modify: `src/electron/preload/index.ts`
- Modify: `src/electron/renderer/src/types/global.d.ts`
- Create: `scripts/test-malware-scan-progress.js`

- [ ] Write tests for queued, scanning, paused, completed, failed, cancelled, restart-resume, checked count, finding count, and monotonic percentage.

```ts
test('scan progress is monotonic and completes at one hundred', async () => {
  const samples = await runFakeScan({ discovered: 100, completedBatches: [10, 50, 100] })
  assert.deepEqual(samples.map((sample) => sample.progress), [10, 50, 100])
  assert.equal(samples.at(-1)?.state, 'completed')
})
```

- [ ] Derive progress from discovered work plus completed work and mark indeterminate stages explicitly; never fabricate progress in Renderer.

```ts
export interface MalwareScanView {
  taskId: string
  state: 'queued' | 'scanning' | 'paused' | 'completed' | 'failed' | 'cancelled'
  progress: number | null
  checkedItems: number
  totalItems: number | null
  findings: number
  stage: string
}
```

- [ ] Persist checkpoints and emit bounded scan views without file contents or internal engine rules.
- [ ] Run scan coordinator, scan store, broker contract, and progress tests; expected: all pass.
- [ ] Commit: `git commit -m "feat(agent): report durable malware scan progress"`.

### Task 6: Implement the approved client shell and liquid scanner

**Files:**
- Modify: `src/electron/renderer/src/App.vue`
- Create: `src/electron/renderer/src/components/home/SecurityHome.vue`
- Create: `src/electron/renderer/src/components/home/LiquidScanOrb.vue`
- Create: `src/electron/renderer/src/components/home/SystemSummary.vue`
- Create: `src/electron/renderer/src/stores/scanner.ts`
- Create: `scripts/test-client-home-contract.js`

- [ ] Write component/contract tests for hidden professional configuration, real progress binding, pause/resume/cancel, restart recovery, and status colors.

```js
const app = readFileSync(join(root, 'src/electron/renderer/src/App.vue'), 'utf8')
for (const forbidden of ['DLP', 'EDR rule', 'policy JSON', '规则 ID']) assert(!app.includes(forbidden))
const orb = readFileSync(join(root, 'src/electron/renderer/src/components/home/LiquidScanOrb.vue'), 'utf8')
assert(orb.includes('scan.progress'), 'liquid level is not bound to Broker scan progress')
```

- [ ] Build the four-entry client navigation: 安全首页、病毒扫描、计算机信息、安全工具; keep only the close window command in chrome.

```ts
export type ClientView = 'home' | 'scanner' | 'computer' | 'tools'
export const CLIENT_NAVIGATION = [
  { id: 'home', label: '安全首页' },
  { id: 'scanner', label: '病毒扫描' },
  { id: 'computer', label: '计算机信息' },
  { id: 'tools', label: '安全工具' },
] as const
```

- [ ] Implement the SVG liquid orb: 0% empty, low-amplitude wide Bezier wave while incomplete, smooth water-level transitions, 100% full, orange findings, red unresolved high risk.
- [ ] Keep continuous animation while visible and reduce frame work when minimized; honor reduced-motion by retaining only height transition.
- [ ] Run client home, EDR UI mode, tray/window, and TypeScript checks; expected: all pass.
- [ ] Commit: `git commit -m "feat(client): add managed security center home"`.

### Task 7: Implement computer information and safe tools

**Files:**
- Create: `src/electron/renderer/src/components/device/ComputerInfo.vue`
- Create: `src/electron/renderer/src/components/tools/SecurityTools.vue`
- Modify: `src/electron/main/modules/monitor_bridge.ts`
- Modify: `src/electron/main/ipc/handler_registry.ts`
- Create: `scripts/test-client-system-info.js`

- [ ] Write tests that calculate network rate from sample deltas instead of displaying cumulative bytes and reject malformed native data.

```ts
test('network rate uses byte deltas', () => {
  const sampler = new NetworkRateSampler()
  sampler.push({ atMs: 1_000, received: 1_000, sent: 500 })
  assert.deepEqual(sampler.push({ atMs: 2_000, received: 3_000, sent: 1_500 }), { inBytesPerSec: 2_000, outBytesPerSec: 1_000 })
})
```

- [ ] Display device, Windows, Agent, CPU, memory, disk, interfaces, IP, uptime, management, and last sync.

```ts
export interface ComputerInformationView {
  deviceName: string
  windowsVersion: string
  agentVersion: string
  cpuPercent: number
  memory: { usedBytes: number; totalBytes: number }
  disks: Array<{ name: string; freeBytes: number; totalBytes: number }>
  network: Array<{ name: string; addresses: string[]; inBytesPerSec: number; outBytesPerSec: number }>
  uptimeSeconds: number
}
```

- [ ] Add only quick scan, full scan, signature update, quarantine view, diagnostics, and repair; policy-disabled actions show administrator-managed state.
- [ ] Run monitor, system-info, broker authorization, and TypeScript tests; expected: all pass.
- [ ] Commit: `git commit -m "feat(client): add system information and safe tools"`.

### Task 8: Add early service startup and fast interactive autostart

**Files:**
- Create: `src/native/src/broker/client_autostart.cpp`
- Create: `src/native/src/broker/client_autostart.h`
- Modify: `src/native/src/native_entry.cpp`
- Modify: `src/native/binding.gyp`
- Modify: `src/electron/build/installer.nsh`
- Modify: `src/electron/main/index.ts`
- Create: `scripts/test-client-autostart.js`

- [ ] Write tests that require Broker `AUTO_START` without delayed-auto, a native Task Scheduler registration path, current-user execution, no highest-privilege UI task, and single-instance activation.

```js
assert(installer.includes('start= auto'), 'Broker is not AUTO_START')
assert(!installer.includes('delayed-auto'), 'Broker uses delayed auto start')
assert(native.includes('TASK_TRIGGER_LOGON'), 'client logon task is missing')
assert(native.includes('TASK_RUNLEVEL_LUA'), 'interactive task requests highest privileges')
assert(main.includes('requestSingleInstanceLock'), 'client can create duplicate instances')
```

- [ ] Implement Task Scheduler registration through COM with a logon trigger, zero delay, quoted executable path, stable task name, and idempotent create/update/delete operations.

```cpp
struct ClientAutostartSpec {
  std::wstring taskName;
  std::wstring executablePath;
  std::wstring arguments;
  std::wstring userSid;
};
DWORD RegisterClientAutostart(const ClientAutostartSpec& spec);
DWORD RemoveClientAutostart(const std::wstring& taskName);
```

- [ ] Keep Broker protection startup synchronous only through pipe, policy restore, and P0 protection readiness; defer management reconnect, history hydration, metrics, OCR, and scheduled scanning.
- [ ] Add a `/ui-autostart` lightweight Renderer path that paints cached state first, obtains the existing single-instance lock, and loads metrics/events after the first visible frame.
- [ ] Measure and record pipe readiness and first-interactive-window timings; expected budgets are 5 seconds and 2 seconds respectively on the declared VM profile.
- [ ] Run: bundled Node `scripts/test-client-autostart.js`, native build, tray/window tests, and TypeScript checks; expected: all pass.
- [ ] Commit: `git commit -m "feat(client): start protection and UI automatically"`.

### Task 9: Complete packaging and VM validation

**Files:**
- Modify: `src/electron/electron-builder.yml`
- Modify: `src/electron/build/installer.nsh`
- Modify: `src/electron/main/index.ts`
- Create: `docs/managed-agent-vm-validation.md`
- Create: `scripts/test-managed-client-package.js`

- [ ] Add enrollment bootstrap configuration without embedding policy signing private keys or reusable tokens.

```json
{
  "version": 1,
  "managementUrl": "https://management.example.test",
  "trustAnchorSha256": "hex-sha256",
  "enrollmentToken": "one-time-short-lived-token"
}
```

- [ ] Verify install, registration, cold-boot Broker startup, user-logon client startup, single-instance behavior, driver startup, quick/full scan, pause/resume, management offline, upgrade, rollback, and uninstall.
- [ ] Run all JavaScript gates, TypeScript checks, native builds, Electron build, and packaged resource verification.
- [ ] Build `PersonalSafer Setup 1.0.0.1.exe`, record SHA256, and run the Windows 10/11 VM matrix.
- [ ] Commit: `git commit -m "build(agent): package the managed endpoint client"`.
