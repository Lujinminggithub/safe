# IM Text DLP Cross-Platform Layering Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Separate IM text DLP business policy and session orchestration from Windows UIA, Hook, shared-memory, SID, HWND, and native-addon details while preserving current Windows behavior.

**Architecture:** Move pure types, protocol validation, and policy evaluation into a domain directory. Move lifecycle orchestration behind platform-neutral ports. Wrap the existing Windows N-API contracts in a Windows adapter selected by one platform factory; Linux and macOS return an explicit unsupported adapter in this phase.

**Tech Stack:** TypeScript 5, Node.js 24, Electron 28, esbuild contract tests, Windows N-API/C++17, Win32 Hook, UI Automation, MSBuild.

**Spec:** `docs/superpowers/specs/2026-12-15-im-text-cross-platform-layering-design.md`

## Global Constraints

- Preserve existing Windows Hook, UIA, cache, policy, and redaction behavior.
- Domain and application files must not import Electron, `native_loader`, platform adapters, or inspect `process.platform`.
- Domain and application files must not contain HWND, SID, UIA, Hook DLL path, mapping name, nonce, send command ID, or `win32Error` fields.
- Raw compose text remains transient and must not enter verdict storage, health, logs, audit, or bootstrap data.
- Linux and macOS return `unsupported`; they must not simulate monitoring or blocking.
- Existing `modules/im_text_protocol.ts`, `modules/im_text_policy.ts`, and `modules/im_text_agent.ts` remain compatible re-export entry points during this migration.
- Native C++ source paths remain unchanged in this phase.
- Every task uses RED-GREEN-REFACTOR and ends in an independent commit.

---

### Task 1: Extract the Platform-Neutral Domain

**Files:**
- Create: `src/electron/main/im_text/domain/types.ts`
- Create: `src/electron/main/im_text/domain/protocol.ts`
- Create: `src/electron/main/im_text/domain/policy.ts`
- Create: `scripts/test-im-domain-boundaries.js`
- Modify: `src/electron/main/modules/im_text_protocol.ts`
- Modify: `src/electron/main/modules/im_text_policy.ts`
- Modify: `scripts/test-im-text-protocol.js`
- Modify: `scripts/test-im-text-policy.js`

**Interfaces:**
- Produces `ImPlatform = 'windows' | 'linux' | 'macos'`.
- Produces `ImArchitecture = 'x86' | 'x64' | 'arm64'`.
- Produces opaque `ImTargetIdentity`, `ImEditorIdentity`, `ImTextVerdict`, `ImAdapterHealth`, `ImApplicationProfile`, and policy types.
- Produces the platform-neutral `parseImApplicationProfile` parser.
- Preserves the legacy Windows-shaped `parseImApplicationDescriptor` temporarily in `modules/im_text_protocol.ts` so Task 1 remains independently compilable. Task 3 moves that parser into the Windows adapter and removes it from the compatibility module.
- Preserves `parseImTextPolicy`, `parseImTextVerdict`, `parseImAdapterHealth`, `normalizeImText`, `sha256ImText`, `compileImTextPolicy`, and `evaluateImText` through compatibility re-exports.

- [ ] **Step 1: Write the failing domain-boundary test**

Bundle the new domain entry points and assert literal behavior:

```js
const types = bundle('src/electron/main/im_text/domain/types.ts')
const protocol = bundle('src/electron/main/im_text/domain/protocol.ts')
const policy = bundle('src/electron/main/im_text/domain/policy.ts')

assert.equal(protocol.parseImApplicationProfile({
  schemaVersion: 1,
  adapterId: 'test-chat',
  platforms: ['windows', 'linux', 'macos'],
  process: { names: ['chat'], publishers: ['Trusted'], architectures: ['x64', 'arm64'] },
  capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true },
}).adapterId, 'test-chat')

assert.equal(policy.evaluateImText(validInput).action, 'block')
assert.equal(JSON.stringify(policy.evaluateImText(validInput)).includes('SECRET-7'), false)
```

The boundary test must also recursively scan the three domain files and fail on imports or tokens for Electron, `native_loader`, `process.platform`, HWND, SID, UIA, Hook DLL, mapping name, nonce, send command ID, or `win32Error`.

- [ ] **Step 2: Run the domain test to verify RED**

Run:

```powershell
node scripts/test-im-domain-boundaries.js
```

Expected: FAIL because `src/electron/main/im_text/domain` does not exist.

- [ ] **Step 3: Move domain code and add compatibility re-exports**

Define the common identity without native handles:

```ts
export interface ImTargetIdentity {
  platform: ImPlatform
  processId: number
  processInstanceId: string
  targetId: string
  surfaceId: string
  editorId: string
}
```

Move platform-neutral validation and evaluation code without changing matching behavior. Keep only the legacy Windows application-descriptor type/parser in `modules/im_text_protocol.ts`; make it import and re-export the new domain types. Replace `modules/im_text_policy.ts` with:

```ts
export * from '../im_text/domain/policy'
```

Keep platform-specific selector details out of `ImApplicationProfile`. Common profiles contain platform, process, architecture, and required capabilities; the Windows selector extension and final compatibility re-export are introduced in Task 3.

- [ ] **Step 4: Run domain and compatibility tests**

Run:

```powershell
node scripts/test-im-domain-boundaries.js
node scripts/test-im-text-protocol.js
node scripts/test-im-text-policy.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: all PASS.

- [ ] **Step 5: Commit the domain extraction**

```powershell
git add src/electron/main/im_text/domain src/electron/main/modules/im_text_protocol.ts src/electron/main/modules/im_text_policy.ts scripts/test-im-domain-boundaries.js scripts/test-im-text-protocol.js scripts/test-im-text-policy.js
git commit -m "refactor: isolate IM text domain"
```

---

### Task 2: Define Platform Ports and Extract Application Orchestration

**Files:**
- Create: `src/electron/main/im_text/application/ports.ts`
- Create: `src/electron/main/im_text/application/agent.ts`
- Create: `scripts/test-im-application-boundaries.js`
- Modify: `src/electron/main/modules/im_text_agent.ts`
- Modify: `scripts/test-im-agent-runtime.js`

**Interfaces:**
- Consumes domain policies, descriptors, identities, verdicts, and health.
- Produces `TargetDiscoveryPort`, `EditorTextPort`, `SendInterceptionPort`, `VerdictStorePort`, `ImPlatformAdapter`, and `ImTextAgent`.
- `ImTextAgent` consumes one `ImPlatformAdapter`; it never consumes the native addon directly.

- [ ] **Step 1: Write failing application-boundary and lifecycle tests**

Create an in-memory adapter implementing the complete real port shape:

```ts
interface ImPlatformAdapter {
  readonly platform: ImPlatform
  readonly discovery: TargetDiscoveryPort
  readonly editors: EditorTextPort
  readonly interception: SendInterceptionPort
  readonly verdicts: VerdictStorePort
}
```

Prove observable lifecycle behavior:

```js
await agent.start()
adapter.started(neutralTarget)
adapter.changed(neutralTarget.editorId, 'SECRET-7')
await clock.advance(100)
assert.equal(adapter.published.at(-1).action, 'block')
assert.equal(adapter.published.at(-1).targetId, 'target-1')
assert.equal(JSON.stringify(adapter.published).includes('SECRET-7'), false)
adapter.exited(neutralTarget)
assert.equal(adapter.activeInterceptions, 0)
```

Test debounce collapse, monotonic revisions, policy generation changes, target limits, password rejection, unsupported probes, cleanup after partial start failure, idempotent stop, and zero raw-text logging.

The boundary scanner must reject Windows-shaped terms and imports from `application/ports.ts` and `application/agent.ts`.

- [ ] **Step 2: Run application tests to verify RED**

Run:

```powershell
node scripts/test-im-application-boundaries.js
node scripts/test-im-agent-runtime.js
```

Expected: FAIL because application ports and the neutral-agent constructor do not exist.

- [ ] **Step 3: Implement ports and migrate the agent**

Use opaque handles owned by adapters:

```ts
export type WatchHandle = string
export type InterceptionHandle = string

export interface EditorSnapshotResult {
  state: 'active' | 'unsupported' | 'degraded'
  text?: string
  editorId?: string
  errorCode?: ImPlatformErrorCode
}
```

The agent passes domain identities to ports, not HWND or native mappings. The platform adapter opens its verdict store during agent start and returns a private adapter context used internally by interception installation.

Replace `modules/im_text_agent.ts` with a compatibility re-export:

```ts
export * from '../im_text/application/agent'
export * from '../im_text/application/ports'
export { evaluateImText } from '../im_text/domain/policy'
```

- [ ] **Step 4: Run application and domain regressions**

Run:

```powershell
node scripts/test-im-application-boundaries.js
node scripts/test-im-agent-runtime.js
node scripts/test-im-domain-boundaries.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: all PASS.

- [ ] **Step 5: Commit the application extraction**

```powershell
git add src/electron/main/im_text/application src/electron/main/modules/im_text_agent.ts scripts/test-im-application-boundaries.js scripts/test-im-agent-runtime.js
git commit -m "refactor: isolate IM text application runtime"
```

---

### Task 3: Implement the Windows Platform Adapter

**Files:**
- Create: `src/electron/main/im_text/platform/windows/types.ts`
- Create: `src/electron/main/im_text/platform/windows/native_contract.ts`
- Create: `src/electron/main/im_text/platform/windows/adapter.ts`
- Create: `scripts/test-im-windows-adapter.js`
- Modify: `src/electron/main/modules/native_loader.ts`

**Interfaces:**
- Consumes the existing `NativeAddon['im_text']` contract.
- Produces `createWindowsImTextAdapter(options): ImPlatformAdapter`.
- Owns Windows SID, HWND, UI thread, command ID, UIA runtime ID, Hook DLL selection, cache mapping, nonce, process creation timestamp, and native error translation.

- [ ] **Step 1: Write the failing Windows translation test**

Use a complete fake matching the current N-API shape and assert translation effects, not mock existence:

```js
const adapter = createWindowsImTextAdapter({
  native,
  session: { sessionId: 1, userSid: 'S-1-5-21-1000' },
  hookDlls: { x86: 'x86.dll', x64: 'x64.dll' },
  discovery,
})

const target = await firstStartedTarget(adapter)
assert.deepEqual(target.identity, {
  platform: 'windows', processId: 400, processInstanceId: '123456',
  targetId: 'windows:400:123456', surfaceId: 'surface:1001', editorId: 'editor:1002',
})

const installed = adapter.interception.install(target, editor, binding)
assert.equal(installed.success, true)
assert.equal(native.lastInstall.hookDllPath, 'x64.dll')
assert.equal(native.lastInstall.topLevelWindow, '0x1001')
```

Also assert x86 selection, arm64 rejection in this phase, SID containment, password rejection, invalid ownership, native error normalization, verdict-store open/close, and cleanup.

- [ ] **Step 2: Run the Windows adapter test to verify RED**

Run:

```powershell
node scripts/test-im-windows-adapter.js
```

Expected: FAIL because the Windows adapter module does not exist.

- [ ] **Step 3: Implement the adapter and private Windows types**

Keep native shapes in `windows/native_contract.ts`; do not widen the global `NativeAddon` interface with domain types. Use private maps from opaque IDs to validated native records. Normalize numeric errors:

```ts
function interceptionError(win32Error: number): ImPlatformErrorCode {
  return win32Error === 5
    ? 'IM_INTERCEPTION_ACCESS_DENIED'
    : 'IM_INTERCEPTION_INSTALL_FAILED'
}
```

The adapter must reject target IDs absent from its validated discovery registry. It must not accept caller-supplied native handles.

- [ ] **Step 4: Run Windows and native contract tests**

Run:

```powershell
node scripts/test-im-windows-adapter.js
node scripts/test-im-uia-provider.js
node scripts/test-im-hook-native.js
node scripts/test-im-hook-protocol.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: all PASS.

- [ ] **Step 5: Commit the Windows adapter**

```powershell
git add src/electron/main/im_text/platform/windows src/electron/main/modules/native_loader.ts scripts/test-im-windows-adapter.js
git commit -m "refactor: wrap Windows IM text capabilities"
```

---

### Task 4: Add Platform Factory and Honest Unsupported Adapters

**Files:**
- Create: `src/electron/main/im_text/platform/unsupported_adapter.ts`
- Create: `src/electron/main/im_text/platform/factory.ts`
- Create: `scripts/test-im-platform-factory.js`

**Interfaces:**
- Produces `createImTextPlatformAdapter(input): ImPlatformAdapter`.
- Windows returns a Windows adapter only when required native capabilities are complete.
- Linux, macOS, missing-native Windows, and Windows arm64 return a stable unsupported adapter.

- [ ] **Step 1: Write failing factory behavior tests**

```js
assert.equal(factory({ runtimePlatform: 'win32', native: completeNative }).platform, 'windows')
assert.equal(factory({ runtimePlatform: 'linux' }).health().errorCode, 'IM_PLATFORM_UNSUPPORTED')
assert.equal(factory({ runtimePlatform: 'darwin' }).health().errorCode, 'IM_PLATFORM_UNSUPPORTED')
assert.equal(factory({ runtimePlatform: 'win32', native: null }).health().errorCode,
  'IM_PLATFORM_CAPABILITY_MISSING')
```

Starting an agent with an unsupported adapter must publish unsupported health, install zero interceptions, and never publish a verdict.

- [ ] **Step 2: Run the factory test to verify RED**

Run:

```powershell
node scripts/test-im-platform-factory.js
```

Expected: FAIL because factory and unsupported adapter modules do not exist.

- [ ] **Step 3: Implement factory and unsupported behavior**

`factory.ts` is the only IM subsystem file allowed to inspect the supplied runtime-platform value. Tests pass the platform explicitly; production bootstrap supplies `process.platform`.

The unsupported adapter returns no target events and bounded health. Every mutating operation returns a failure with either `IM_PLATFORM_UNSUPPORTED` or `IM_PLATFORM_CAPABILITY_MISSING`.

- [ ] **Step 4: Run factory, application, and boundary tests**

Run:

```powershell
node scripts/test-im-platform-factory.js
node scripts/test-im-application-boundaries.js
node scripts/test-im-domain-boundaries.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: all PASS.

- [ ] **Step 5: Commit platform selection**

```powershell
git add src/electron/main/im_text/platform/unsupported_adapter.ts src/electron/main/im_text/platform/factory.ts scripts/test-im-platform-factory.js
git commit -m "feat: select IM text platform adapters"
```

---

### Task 5: Switch Bootstrap to the Layered Runtime

**Files:**
- Create: `src/electron/main/im_text/bootstrap.ts`
- Modify: `src/electron/main/im_agent_entry.ts`
- Modify: `scripts/test-im-agent-runtime.js`
- Modify: `src/electron/vite.config.ts`

**Interfaces:**
- Produces `createImTextAgentRuntime(bootstrap, dependencies): ImTextAgentRuntime`.
- `im_agent_entry.ts` parses bounded bootstrap data, obtains the platform adapter from the factory, starts the agent, and installs bounded shutdown cleanup.
- Bootstrap preserves the current bounded Windows session fields (`userSid`, cache mapping name, and cache nonce) for compatibility, but they terminate at the bootstrap/Windows-factory boundary and never enter domain or application objects. It contains no policy secret, raw text, or arbitrary window/process handles.

- [ ] **Step 1: Write failing bootstrap behavior tests**

Build the entry and runtime with injected dependencies. Assert:

```js
const runtime = createImTextAgentRuntime(validBootstrap, dependencies)
await runtime.start()
assert.equal(dependencies.factoryCalls[0].runtimePlatform, 'win32')
await runtime.stop()
assert.equal(dependencies.adapter.activeResources, 0)
```

Reject unknown bootstrap fields including `text`, `content`, `message`, `clipboard`, `hwnd`, or Hook paths. Continue validating the existing `userSid`, cache mapping name, and cache nonce fields exactly, and preserve the bounded base64url argument contract.

- [ ] **Step 2: Run bootstrap tests to verify RED**

Run:

```powershell
node scripts/test-im-agent-runtime.js
```

Expected: FAIL because `createImTextAgentRuntime` does not exist and the entry does not use the platform factory.

- [ ] **Step 3: Implement layered bootstrap wiring**

Keep CLI parsing independent from startup so tests can import it without launching an agent. The executable branch calls the factory exactly once, starts exactly one agent, and handles `SIGINT`, `SIGTERM`, and process disconnect through idempotent `stop()`.

- [ ] **Step 4: Build and verify the independent entry**

Run:

```powershell
node scripts/test-im-agent-runtime.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
Push-Location src/electron
node node_modules/vite/bin/vite.js build
Pop-Location
Test-Path src/electron/dist-electron/main/im_agent_entry.js
```

Expected: all commands PASS and `Test-Path` prints `True`.

- [ ] **Step 5: Commit bootstrap migration**

```powershell
git add src/electron/main/im_text/bootstrap.ts src/electron/main/im_agent_entry.ts src/electron/vite.config.ts scripts/test-im-agent-runtime.js
git commit -m "refactor: bootstrap layered IM text runtime"
```

---

### Task 6: Run Full Windows Regression and Record the New Boundary

**Files:**
- Create: `docs/engineering/im-text-platform-boundaries.md`
- Modify: `docs/engineering-memory.md`

**Interfaces:**
- Documents the stable domain/application/platform ownership rules.
- Provides the starting checklist for the separate Windows closeout review.

- [ ] **Step 1: Write the platform-boundary documentation**

Document:

- allowed dependency direction;
- each port and its ownership;
- Windows native contract location;
- Linux/macOS unsupported state;
- raw-text lifetime and prohibited persistence;
- commands required before changing a platform adapter;
- the explicit Windows closeout-review categories from the spec.

- [ ] **Step 2: Run static and behavioral regression gates**

Run:

```powershell
node scripts/test-im-domain-boundaries.js
node scripts/test-im-application-boundaries.js
node scripts/test-im-windows-adapter.js
node scripts/test-im-platform-factory.js
node scripts/test-im-agent-runtime.js
node scripts/test-im-uia-provider.js
node scripts/test-im-hook-native.js
node scripts/test-im-hook-protocol.js
node scripts/test-im-text-protocol.js
node scripts/test-im-text-policy.js
node scripts/test-broker-authorization.js
node scripts/test-client-self-protection.js
node scripts/test-managed-policy-contract.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: all PASS.

- [ ] **Step 3: Rebuild Windows native artifacts**

Run:

```powershell
$env:PS_UPGRADE_SIGNER_SHA256='81e2e9f9fbd712492e58ed5dc9856ebc134f79dbac75d4918ab7d52c21caad10'
Push-Location src/native
npx.cmd node-gyp rebuild
Pop-Location
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-im-hook.ps1
```

Expected: N-API, Broker, x86 Hook, x64 Hook, and synthetic chat build successfully.

- [ ] **Step 4: Re-run native-dependent tests after rebuild**

Run:

```powershell
node scripts/test-im-uia-provider.js
node scripts/test-im-hook-native.js
node scripts/test-im-hook-protocol.js
node scripts/test-broker-authorization.js
```

Expected: all PASS against freshly rebuilt artifacts.

- [ ] **Step 5: Commit documentation and final boundary state**

```powershell
git add docs/engineering/im-text-platform-boundaries.md docs/engineering-memory.md
git commit -m "docs: record IM text platform boundaries"
```

After this commit, perform the separate Windows completion review described by the design. Do not mix Windows feature completion fixes into the layering branch.
