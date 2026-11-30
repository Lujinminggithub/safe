# IM Text DLP Hook Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and validate the version-independent Windows foundation that reads active IM compose text through UIA/standard controls, precomputes DLP verdicts, and blocks supported send messages through x86/x64 thread hooks without recording global keystrokes or persisting message text.

**Architecture:** A protected interactive-session agent discovers approved chat processes, reads only the active non-password editor, evaluates a bounded text policy, and publishes hash-bound verdicts to a LocalSystem/user-SID protected shared cache. Minimal x86/x64 Hook DLLs observe only approved UI threads and suppress configured send messages when the current editor revision has a matching block verdict. SYSTEM Broker supplies policy and records redacted audit; a synthetic Win32 chat app proves the complete path before any real application adapter is attempted.

**Tech Stack:** Windows C++17, Win32 Hooks, UI Automation COM, N-API, TypeScript, Electron 28, Node.js contract tests, MSBuild/Visual Studio, existing PersonalSafer Broker protocol and unified policy model.

**Spec:** `docs/superpowers/specs/2026-11-30-im-text-dlp-hook-design.md`

## Global Constraints

- Hook captures send triggers only; it never records global keystrokes or reconstructs text from keys.
- Text comes from UIA `TextPattern`/`ValuePattern` or bounded `WM_GETTEXT` with `SendMessageTimeout`.
- Password/login/security-desktop controls are never read.
- Raw compose text remains only in bounded session-agent memory; it is never written to disk, Broker IPC, audit, logs, management APIs, or shared memory.
- Shared cache keys bind session ID, PID, process creation time, top-level HWND, editor runtime identity, monotonic content revision, content SHA-256, and policy generation.
- Hook callback performs no disk, network, Broker, policy parsing, regex, COM, UIA, allocation-heavy, or unbounded work.
- Hook local wait budget is at most 20 ms; default stale/missing verdict behavior is audit/allow unless a signed strict policy selects block.
- Hook DLLs and the session agent are signed/hashed product components and may target only allowlisted image names with a verified publisher, image path, architecture, PID, and creation time.
- Unsupported or failed capability probes report `unsupported` or `audit_only`; they must never report `active`.
- Phase 1 targets the included synthetic Win32 chat application only. Real WeChat/QQ/DingTalk/Feishu adapters require a later application-specific plan based on captured capability-probe evidence.
- Every production change follows RED → GREEN → refactor and ends in a focused commit.

---

## File Structure

### New TypeScript modules

- `src/electron/main/modules/im_text_protocol.ts`: exact bounded descriptor, snapshot, verdict, health, and audit schemas.
- `src/electron/main/modules/im_text_policy.ts`: Unicode normalization and bounded keyword/regex/dictionary/label evaluation.
- `src/electron/main/modules/im_text_agent.ts`: interactive-session discovery, UIA snapshots, debounce, cache publication, Hook lifecycle, and health.
- `src/electron/main/im_agent_entry.ts`: isolated agent process entry and authenticated Broker lifecycle.

### New native components

- `src/native/src/im_text/im_hook_protocol.h`: fixed-layout cross-process cache and Hook control protocol.
- `src/native/src/im_text/im_shared_cache.cpp`: shared-memory creation, ACL validation, snapshot publication, and lookup.
- `src/native/src/im_text/im_uia_provider.h/.cpp`: UIA discovery and bounded compose snapshots exposed through N-API.
- `src/native/src/im_text/im_hook_host.h/.cpp`: target validation and `SetWindowsHookEx` install/remove exposed through N-API.
- `src/native/src/im_text/im_message_hook.cpp`: minimal DLL Hook callback.
- `src/native/PersonalSaferImHook.vcxproj`: Win32/x64 Hook DLL build target.
- `src/native/src/im_text/im_test_chat.cpp`: synthetic standard Win32 chat program used only by tests.
- `src/native/PersonalSaferImTestChat.vcxproj`: test chat executable build target.
- `scripts/lib/im-test-chat.js`: bounded process/contract helper shared by native, UIA, and end-to-end tests.

### Modified integration files

- `src/native/src/native_entry.cpp`: register UIA/cache/Hook N-API namespaces.
- `src/native/binding.gyp`: compile native host files and link UIAutomation/OLE dependencies.
- `src/electron/main/modules/native_loader.ts`: typed `im_text` native interface.
- `src/electron/main/modules/broker_protocol.ts`: add IM policy, audit, health, and lifecycle methods.
- `src/electron/main/modules/broker_authorization.ts`: exact role permissions for the protected session agent.
- `src/electron/main/modules/system_broker.ts`: policy projection, session-agent supervision, redacted audit, and health dispatch.
- `src/electron/main/index.ts`: start/stop the isolated session agent for the active interactive session.
- `src/electron/vite.config.ts`: build `im_agent_entry.ts` as a Node-mode main entry.
- `src/electron/scripts/copy-native.js`: copy x86/x64 Hook DLLs and the synthetic app test artifact only in test mode.
- `src/electron/scripts/prepare-upgrade-payload.js`: include signed Hook DLLs and IM agent runtime.
- `src/electron/main/ipc/handler_registry.ts`: expose read-only IM protection status.
- `src/electron/preload/index.ts`: expose read-only status API.
- `src/electron/renderer/src/types/global.d.ts`: add status DTO.
- `src/electron/renderer/src/components/dlp/DlpStatus.vue`: display app capability state without raw text.

### New tests

- `scripts/test-im-text-protocol.js`
- `scripts/test-im-text-policy.js`
- `scripts/test-im-hook-native.js`
- `scripts/test-im-uia-provider.js`
- `scripts/test-im-agent-runtime.js`
- `scripts/test-im-broker-boundary.js`
- `scripts/test-im-packaging.js`
- `scripts/test-im-text-e2e.js`

---

### Task 1: Exact IM Text Protocol and Descriptor Validation

**Files:**
- Create: `src/electron/main/modules/im_text_protocol.ts`
- Create: `scripts/test-im-text-protocol.js`

**Interfaces:**
- Produces: `parseImApplicationDescriptor(value: unknown): ImApplicationDescriptor`
- Produces: `parseImTextPolicy(value: unknown): ImTextPolicy`
- Produces: `parseImTextVerdict(value: unknown): ImTextVerdict`
- Produces: exact DTOs `ImEditorIdentity`, `ImTextSnapshotMetadata`, `ImTextVerdict`, `ImAdapterHealth`, `ImTextAuditEvent`

- [ ] **Step 1: Write the failing protocol test**

Create `scripts/test-im-text-protocol.js` that bundles the TypeScript module using the repository's installed esbuild, then asserts exact parsing:

```js
const valid = {
  schemaVersion: 1,
  adapterId: 'test-win32-chat',
  process: {
    names: ['PersonalSaferImTestChat.exe'],
    publishers: ['PersonalSafer Test'],
    architectures: ['x64'],
  },
  windows: { topLevelClasses: ['PersonalSaferImTestChat'], titlePatterns: [] },
  editor: {
    automationIds: ['compose'],
    controlTypes: ['Edit'],
    patterns: ['ValuePattern'],
    allowStandardEditFallback: true,
  },
  send: {
    automationIds: ['send'],
    names: ['Send'],
    keyboardGestures: ['Enter'],
    newlineGestures: ['Ctrl+Enter'],
  },
  capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true },
}

assert.deepEqual(api.parseImApplicationDescriptor(valid), valid)
assert.throws(() => api.parseImApplicationDescriptor({ ...valid, unknown: true }),
  /IM_DESCRIPTOR_FIELDS_INVALID/)
assert.throws(() => api.parseImApplicationDescriptor({ ...valid,
  process: { ...valid.process, names: ['*'] } }), /IM_DESCRIPTOR_PROCESS_INVALID/)
```

Also assert maximum process names, selector lengths, gesture enum, duplicate fields, verdict hash format, non-negative revision, policy generation, and allowed health states.

- [ ] **Step 2: Run the protocol test to verify RED**

Run:

```powershell
node scripts/test-im-text-protocol.js
```

Expected: failure because `im_text_protocol.ts` does not exist.

- [ ] **Step 3: Implement exact bounded schemas**

Implement exact plain-object checks and exported types. Required verdict shape:

```ts
export interface ImTextVerdict {
  schemaVersion: 1
  sessionId: number
  processId: number
  processCreateTimeMs: number
  topLevelWindow: string
  editorRuntimeId: string
  contentRevision: number
  contentSha256: string
  policyGeneration: number
  action: 'allow' | 'audit' | 'block'
  ruleIds: string[]
  classification?: { label: string; level: number }
  createdAtMonotonicMs: number
  expiresAtMonotonicMs: number
}
```

Reject unknown fields, duplicate list entries, wildcard process names, unbounded strings, empty publishers, unsupported architectures, password selectors, unknown gestures, invalid hashes, timestamps, revisions, or actions.

- [ ] **Step 4: Run protocol test and TypeScript check**

Run:

```powershell
node scripts/test-im-text-protocol.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add scripts/test-im-text-protocol.js src/electron/main/modules/im_text_protocol.ts
git commit -m "feat: define bounded IM text protocol"
```

---

### Task 2: In-Memory Text Policy and Redacted Evidence

**Files:**
- Create: `src/electron/main/modules/im_text_policy.ts`
- Create: `scripts/test-im-text-policy.js`

**Interfaces:**
- Consumes: `ImTextPolicy`, `ImTextVerdict`, `ImEditorIdentity` from Task 1.
- Produces: `normalizeImText(text: string): string`
- Produces: `sha256ImText(text: string): string`
- Produces: `evaluateImText(input: ImTextEvaluationInput): ImTextEvaluationResult`

- [ ] **Step 1: Write failing behavior tests**

The test must prove real evaluation and redaction:

```js
const result = api.evaluateImText({
  text: '客户密钥： SECRET-1234 ',
  policyGeneration: 7,
  policy: {
    schemaVersion: 1,
    enabled: true,
    failureMode: 'audit',
    keywords: ['客户密钥'],
    regexPatterns: ['SECRET-[0-9]+'],
    dictionaries: [],
    labels: [],
    maximumCharacters: 32768,
    verdictTtlMs: 3000,
  },
  identity: {
    sessionId: 1,
    processId: 100,
    processCreateTimeMs: 123456,
    topLevelWindow: '0x1001',
    editorRuntimeId: 'uia:1.2.3',
    contentRevision: 1,
  },
  nowMonotonicMs: 100,
})
assert.equal(result.action, 'block')
assert.deepEqual(result.ruleIds, ['keyword:客户密钥', 'regex:1'])
assert.match(result.contentSha256, /^[a-f0-9]{64}$/)
assert.equal(JSON.stringify(result).includes('SECRET-1234'), false)
```

Add Unicode NFKC, Chinese whitespace, empty text, regex compilation rejection, max character boundary, password exclusion, label priority, and policy-disabled cases.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-text-policy.js
```

Expected: missing module/function failure.

- [ ] **Step 3: Implement minimal bounded evaluator**

Use NFKC normalization, remove control characters except CR/LF/TAB, compact abnormal whitespace between Han characters, and cap before regex evaluation. Compile regex only at signed policy load, not on each editor change. Return only action, hash, rule IDs, classification, and timing metadata; clear caller-owned temporary buffers where possible.

- [ ] **Step 4: Run focused and TypeScript tests**

```powershell
node scripts/test-im-text-policy.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
```

Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add scripts/test-im-text-policy.js src/electron/main/modules/im_text_policy.ts
git commit -m "feat: evaluate IM compose text in memory"
```

---

### Task 3: Fixed Shared Cache Protocol and Native Known-Answer Test

**Files:**
- Create: `src/native/src/im_text/im_hook_protocol.h`
- Create: `src/native/src/im_text/im_shared_cache.cpp`
- Create: `src/native/src/im_text/im_shared_cache.h`
- Create: `scripts/test-im-hook-protocol.js`
- Modify: `src/native/binding.gyp`
- Modify: `src/native/src/native_entry.cpp`

**Interfaces:**
- Produces native namespace `addon.im_text.cache`:
  - `create(input: { sessionId: number; userSid: string; capacity: number }): { mappingName: string; nonce: string }`
  - `publish(verdict: ImTextVerdict): boolean`
  - `remove(processId: number, processCreateTimeMs: number): boolean`
  - `close(): void`
- Produces C interface `PS_IM_CACHE_LOOKUP_RESULT PsImLookupVerdict(const PS_IM_CACHE_QUERY*)` for the Hook DLL.

- [ ] **Step 1: Write failing native contract test**

The Node test must compile/load the addon and verify:

```js
const { execFileSync } = require('node:child_process')
const whoami = execFileSync(`${process.env.SystemRoot}\\System32\\whoami.exe`,
  ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true })
const currentUserSid = /"(S-[0-9-]+)"/i.exec(whoami)?.[1]
assert(currentUserSid, 'current user SID is unavailable')

const cache = addon.im_text.cache.create({
  sessionId: 1,
  userSid: currentUserSid,
  capacity: 64,
})
assert.match(cache.mappingName, /^Local\\PersonalSafer-ImVerdict-/)
assert.match(cache.nonce, /^[a-f0-9]{32}$/)
assert.equal(addon.im_text.cache.publish(verdict), true)
assert.deepEqual(addon.im_text.cache.lookupForContract(query).action, 'block')
assert.equal(addon.im_text.cache.lookupForContract({ ...query, contentRevision: 2 }).state, 'stale')
```

Assert wrong PID/create time, policy generation, editor ID, nonce, expired timestamp, damaged magic/version, capacity overflow, non-numeric handles, and cache close behavior. Inspect the mapping DACL and require only LocalSystem and the requested user SID.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-hook-protocol.js
```

Expected: `addon.im_text` missing.

- [ ] **Step 3: Implement the fixed protocol**

Define only fixed-width integer fields and bounded UTF-16 identifiers in `im_hook_protocol.h`. Do not place JavaScript objects, pointers, raw text, variable offsets, Cookie values, or tokens in shared memory. Use an interlocked sequence lock per slot and a fixed maximum rule-ID digest/count. Create the mapping with an explicit SDDL containing only `SY` and the target SID.

- [ ] **Step 4: Register the N-API namespace and build**

Add native sources and `ole32`, `advapi32` dependencies to `binding.gyp`; register `InitImTextAddon` from `native_entry.cpp`.

Run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-native.ps1
node scripts/test-im-hook-protocol.js
```

Expected: native build and test PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/native/src/im_text src/native/binding.gyp src/native/src/native_entry.cpp scripts/test-im-hook-protocol.js
git commit -m "feat: add protected IM verdict cache"
```

---

### Task 4: Minimal x86/x64 Message Hook and Synthetic Chat Application

**Files:**
- Create: `src/native/src/im_text/im_message_hook.cpp`
- Create: `src/native/src/im_text/im_hook_host.cpp`
- Create: `src/native/src/im_text/im_hook_host.h`
- Create: `src/native/src/im_text/im_test_chat.cpp`
- Create: `src/native/PersonalSaferImHook.vcxproj`
- Create: `src/native/PersonalSaferImTestChat.vcxproj`
- Create: `scripts/build-im-hook.ps1`
- Create: `scripts/lib/im-test-chat.js`
- Create: `scripts/test-im-hook-native.js`
- Modify: `src/native/binding.gyp`
- Modify: `src/native/src/native_entry.cpp`
- Modify: `src/electron/main/modules/native_loader.ts`

**Interfaces:**
- Produces `addon.im_text.hook.install(input): { success: boolean; win32Error: number; hookId: string }`
- Produces `addon.im_text.hook.remove(hookId): { success: boolean; win32Error: number }`
- Produces `addon.im_text.hook.status(): HookStatus[]`
- Synthetic app accepts `--contract-file=<path>` and records delivered sends without network access.
- Produces test helper `startImTestChat(options): Promise<TestChatHandle>`, where `TestChatHandle` contains `processId`, `processCreateTimeMs`, `uiThreadId`, `topLevelWindow`, `editorWindow`, `sendWindow`, `setText(text)`, `composeText()`, `pressEnter()`, `pressCtrlEnter()`, `clickSend()`, `delivered()`, and `close()`.

- [ ] **Step 1: Write failing native end-to-end test**

The test launches `PersonalSaferImTestChat.exe`, obtains its PID/UI thread/window/editor handles from a bounded JSON contract file, creates the shared cache, and installs the matching architecture Hook. It must prove:

```js
await chat.setText('public')
await chat.publishVerdict('allow')
await chat.pressEnter()
assert.deepEqual(await chat.delivered(), ['public'])

await chat.setText('secret')
await chat.publishVerdict('block')
await chat.pressEnter()
assert.deepEqual(await chat.delivered(), ['public'])
assert.equal(await chat.composeText(), 'secret')
```

Also test Ctrl+Enter newline, Send button click, stale revision, invalid nonce, uninstall while typing, repeated install/remove, process exit, and wrong-PID mapping.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-hook-native.js
```

Expected: missing Hook DLL/test executable.

- [ ] **Step 3: Implement the synthetic chat and Hook DLL**

The test chat uses standard top-level, Edit, and Button controls. The Hook callback handles only the configured UI thread and exact Enter/button messages. It derives the focused editor HWND/runtime identifier from the fixed control contract, reads no raw text, performs a fixed cache lookup, and replaces a blocked queued message with `WM_NULL`. Export a single `GetMsgProc` Hook procedure and a small initialization entry that validates mapping name, nonce, PID, process creation time, editor ID, and policy generation.

- [ ] **Step 4: Build both architectures**

`scripts/build-im-hook.ps1` must invoke MSBuild for `Win32|Release` and `x64|Release`, output:

```text
build/im-hook/x86/Release/PersonalSaferImHook.dll
build/im-hook/x64/Release/PersonalSaferImHook.dll
build/im-hook/x64/Release/PersonalSaferImTestChat.exe
```

Run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-im-hook.ps1
node scripts/test-im-hook-native.js
```

Expected: both DLLs build; x64 synthetic end-to-end PASS. If an x86 test host is available, run the same contract against x86; otherwise the x86 DLL PE architecture and exported Hook procedure remain a required build gate.

- [ ] **Step 5: Commit**

```powershell
git add src/native/src/im_text src/native/PersonalSaferImHook.vcxproj src/native/PersonalSaferImTestChat.vcxproj src/native/binding.gyp src/native/src/native_entry.cpp src/electron/main/modules/native_loader.ts scripts/build-im-hook.ps1 scripts/test-im-hook-native.js
git commit -m "feat: intercept supported IM send messages"
```

---

### Task 5: UIA and Standard Edit Text Provider

**Files:**
- Create: `src/native/src/im_text/im_uia_provider.h`
- Create: `src/native/src/im_text/im_uia_provider.cpp`
- Create: `scripts/test-im-uia-provider.js`
- Modify: `src/native/binding.gyp`
- Modify: `src/native/src/native_entry.cpp`
- Modify: `src/electron/main/modules/native_loader.ts`

**Interfaces:**
- Produces `addon.im_text.uia.discover(input: DescriptorProbeInput): DescriptorProbeResult`
- Produces `addon.im_text.uia.snapshot(input: EditorSnapshotInput): EditorSnapshotResult`
- Produces `addon.im_text.uia.watch(input, callback): string`
- Produces `addon.im_text.uia.unwatch(watchId): boolean`

- [ ] **Step 1: Write failing provider tests**

Against the synthetic chat app, assert:

```js
const probe = addon.im_text.uia.discover({ processId, processCreateTimeMs, descriptor })
assert.equal(probe.state, 'active')
assert.equal(probe.editor.isPassword, false)
assert.equal(probe.editor.pattern, 'ValuePattern')

await chat.setText('客户机密')
const snapshot = addon.im_text.uia.snapshot(probe.editor)
assert.equal(snapshot.text, '客户机密')
assert.match(snapshot.runtimeId, /^[A-Za-z0-9:.-]{1,256}$/)
```

Add password Edit, oversized value, hung-window `WM_GETTEXT` timeout, destroyed HWND, wrong PID/create time, missing send button, and a control without Text/Value patterns. Require `unsupported`, not a fabricated empty success.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-uia-provider.js
```

Expected: missing `uia` namespace.

- [ ] **Step 3: Implement provider with strict ownership checks**

Initialize COM in MTA, use `IUIAutomation`, inspect `UIA_IsPasswordPropertyId`, `TextPattern`, and `ValuePattern`. Before and after each snapshot validate owning PID and process creation time. Standard Edit fallback must use `SendMessageTimeoutW` with `SMTO_ABORTIFHUNG | SMTO_BLOCK`, a 50 ms hard timeout, and a 32 KiB maximum. Never expose password text or an unbounded BSTR.

- [ ] **Step 4: Build and run provider tests**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-native.ps1
node scripts/test-im-uia-provider.js
```

Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add src/native/src/im_text/im_uia_provider.* src/native/binding.gyp src/native/src/native_entry.cpp src/electron/main/modules/native_loader.ts scripts/test-im-uia-provider.js
git commit -m "feat: read bounded IM compose text"
```

---

### Task 6: Interactive Session Agent Runtime

**Files:**
- Create: `src/electron/main/modules/im_text_agent.ts`
- Create: `src/electron/main/im_agent_entry.ts`
- Create: `scripts/test-im-agent-runtime.js`
- Modify: `src/electron/vite.config.ts`

**Interfaces:**
- Consumes protocol/policy from Tasks 1–2 and native cache/Hook/UIA from Tasks 3–5.
- Produces `new ImTextAgent(options: ImTextAgentOptions, dependencies: ImTextAgentDependencies)`, where dependencies contain exact `native.uia`, `native.cache`, `native.hook`, `evaluateImText`, monotonic-clock, bounded-timer, and redacted-logger interfaces.
- Produces `ImTextAgent.start(): Promise<void>`
- Produces `ImTextAgent.stop(): Promise<void>`
- Produces `ImTextAgent.status(): ImAdapterHealth[]`
- Produces Node-mode entry argument `--im-session-agent=<base64url bootstrap>` where bootstrap contains only bounded IDs, pipe/mapping names, nonce, session ID, and policy generation; no raw policy secret or text.

- [ ] **Step 1: Write failing runtime tests**

Bundle the module and inject real fake-native boundaries that preserve state. Assert:

```js
await agent.start(config)
native.emitTargetStarted(target)
native.emitEditorChanged({ ...editor, text: 'SECRET-7' })
clock.advance(100)
assert.equal(native.lastPublished.action, 'block')
assert.equal(JSON.stringify(native.lastPublished).includes('SECRET-7'), false)
native.emitTargetExited(target.processId)
assert.equal(native.hooks.length, 0)
```

Cover one agent per session, descriptor mismatch, publisher mismatch, password editor, debounce collapse, revision monotonicity, policy generation change, stale verdict expiry, queue overflow, process exit, stop idempotency, and zero raw-text logging.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-agent-runtime.js
```

Expected: module missing.

- [ ] **Step 3: Implement runtime lifecycle**

Use `SetWinEventHook` callbacks through the native provider to discover/focus/watch approved targets. On content change, copy the bounded text into a temporary Buffer, normalize/evaluate/hash, publish only the verdict, then overwrite the temporary Buffer. Install a Hook only after capability probe returns readable editor and cancelable send. Maintain one Hook per PID/create time/UI thread and remove on exit, descriptor change, policy expiry, logout, or stop.

- [ ] **Step 4: Build agent entry and run tests**

Add `im_agent_entry.ts` as a Vite main entry. Run:

```powershell
node scripts/test-im-agent-runtime.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
node src/electron/node_modules/vite/bin/vite.js build
```

Expected: PASS and `dist-electron/main/im_agent_entry.js` exists.

- [ ] **Step 5: Commit**

```powershell
git add src/electron/main/modules/im_text_agent.ts src/electron/main/im_agent_entry.ts src/electron/vite.config.ts scripts/test-im-agent-runtime.js
git commit -m "feat: run protected IM text session agent"
```

---

### Task 7: Broker Policy, Agent Authentication, Audit, and Supervision

**Files:**
- Create: `scripts/test-im-broker-boundary.js`
- Modify: `src/electron/main/modules/broker_protocol.ts`
- Modify: `src/electron/main/modules/broker_authorization.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Modify: `src/native/src/broker/client_autostart.h`
- Modify: `src/native/src/broker/client_autostart.cpp`
- Modify: `src/native/src/broker/service_main.cpp`

**Interfaces:**
- Adds role `im_session_agent` with a per-session 32-byte token.
- Adds Broker methods:
  - `im.text.bootstrap`
  - `im.text.policy`
  - `im.text.audit`
  - `im.text.health`
  - `im.text.shutdown`
- Adds native launch input `{ sessionId, userSid, executablePath, entryPath, bootstrapHandle }`.

- [ ] **Step 1: Write failing boundary tests**

Extend authorization tests to prove:

```js
assert.equal(isBrokerMethodAllowed('im_session_agent', 'im.text.policy'), true)
assert.equal(isBrokerMethodAllowed('im_session_agent', 'policy.set'), false)
assert.equal(isBrokerMethodAllowed('ui_readonly', 'im.text.audit'), false)
```

The new test must also prove session token replay rejection, wrong SID/session rejection, audit payload unknown-field rejection, max rule IDs, valid SHA-256 only, no `text/content/message/clipboard` fields, health state bounds, and that service-internal callers cannot impersonate an IM session without the session token.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-broker-boundary.js
node scripts/test-broker-authorization.js
```

Expected: missing role/method failures.

- [ ] **Step 3: Implement per-session token and Broker dispatch**

Broker generates a random 32-byte token, stores it in a LocalSystem/target-user-SID protected inherited handle or protected per-session file, and launches the Node-mode agent in the active session. Authentication payload binds role, session ID, user SID, timestamp, nonce, method, params digest, and token HMAC. `im.text.policy` returns only the projected IM policy/descriptors. `im.text.audit` accepts only redacted bounded evidence and appends through existing event persistence. Broker never receives raw compose text.

- [ ] **Step 4: Implement supervision and lifecycle**

Extend the existing active-session launcher to launch exactly one agent per active session, monitor process identity by PID/create time/full path, restart with bounded 1/2/5/10/30-second backoff, and pause during maintenance, logout, shutdown, upgrade, and uninstall. A crash storm marks capability degraded without disabling the driver or desktop client.

- [ ] **Step 5: Run Broker/native regression**

```powershell
node scripts/test-im-broker-boundary.js
node scripts/test-broker-authorization.js
node scripts/test-client-autostart.js
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-native.ps1
```

Expected: PASS.

- [ ] **Step 6: Commit**

```powershell
git add scripts/test-im-broker-boundary.js src/electron/main/modules/broker_protocol.ts src/electron/main/modules/broker_authorization.ts src/electron/main/modules/system_broker.ts src/native/src/broker/client_autostart.* src/native/src/broker/service_main.cpp
git commit -m "feat: supervise authenticated IM session agent"
```

---

### Task 8: Packaging, Upgrade, Uninstall, and Self-Protection

**Files:**
- Create: `scripts/test-im-packaging.js`
- Modify: `src/electron/scripts/copy-native.js`
- Modify: `src/electron/scripts/prepare-upgrade-payload.js`
- Modify: `src/electron/electron-builder.yml`
- Modify: `src/electron/build/installer.nsh`
- Modify: `src/kernel/core/protect.c`
- Modify: `src/kernel/core/protect.h`
- Modify: `src/native/src/broker/service_main.cpp`

**Interfaces:**
- Packages `resources/im-hook/x86/PersonalSaferImHook.dll`, `resources/im-hook/x64/PersonalSaferImHook.dll`, and `resources/im-runtime/im_agent_entry.js`.
- Registers the current session-agent PID/image with existing product process protection.

- [ ] **Step 1: Write failing packaging and lifecycle tests**

Assert build scripts require both DLL architectures, compare source/destination SHA-256, package the agent entry, and reject missing artifacts. Assert installer/uninstaller lifecycle order:

```text
stop/revoke IM Hooks
stop IM session agent
open authorized maintenance window
stop desktop client/Broker
modify/remove files
relock and restart
```

Extend self-protection contract tests so the registered agent cannot be terminated, suspended, injected, or modified outside authorized maintenance.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-packaging.js
node scripts/test-client-self-protection.js
```

Expected: missing package/lifecycle assertions.

- [ ] **Step 3: Implement packaging and lifecycle**

Copy only verified Release artifacts. Add exact resource paths. Before maintenance, Broker orders the session agent to remove all Hooks and confirms zero active hooks with a bounded timeout; if confirmation fails, terminate only the verified product agent inside the authorized maintenance window. Register/unregister agent process identity with existing kernel protection state.

- [ ] **Step 4: Build unpacked product and inspect artifacts**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-im-hook.ps1
node src/electron/scripts/copy-native.js
node src/electron/scripts/prepare-upgrade-payload.js
node src/electron/node_modules/electron-builder/out/cli/cli.js --dir
node scripts/test-im-packaging.js
node scripts/test-client-self-protection.js
```

Expected: PASS; hashes match and both Hook DLLs plus agent runtime exist in `dist/win-unpacked/resources`.

- [ ] **Step 5: Commit**

```powershell
git add scripts/test-im-packaging.js src/electron/scripts/copy-native.js src/electron/scripts/prepare-upgrade-payload.js src/electron/electron-builder.yml src/electron/build/installer.nsh src/kernel/core/protect.* src/native/src/broker/service_main.cpp
git commit -m "feat: package and protect IM text adapter"
```

---

### Task 9: Read-Only Product Status and User Alerts

**Files:**
- Create: `scripts/test-im-text-status-ui.js`
- Modify: `src/electron/main/ipc/handler_registry.ts`
- Modify: `src/electron/preload/index.ts`
- Modify: `src/electron/renderer/src/types/global.d.ts`
- Modify: `src/electron/renderer/src/stores/dlp.ts`
- Modify: `src/electron/renderer/src/components/dlp/DlpStatus.vue`
- Modify: `src/electron/main/modules/security_alert_bridge.ts`

**Interfaces:**
- Adds read-only IPC `dlp:get-im-text-status`.
- Exposes `saferAPI.dlp.getImTextStatus(): Promise<ImAdapterHealth[]>`.
- Uses existing `security:alert` for block notifications with redacted fields.

- [ ] **Step 1: Write failing UI contract test**

Mount the real DLP view with a complete IPC fixture and assert states:

```text
微信：文字发送保护 active
QQ：audit_only（发送动作不可取消）
钉钉：unsupported（未发现可读编辑区）
```

Assert no policy editor can manually mark an adapter active, no raw text appears in DOM/alerts, and a block alert shows application, generic rule explanation, and action only.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-text-status-ui.js
```

Expected: status API/view missing.

- [ ] **Step 3: Implement read-only status and alerts**

Broker health is authoritative. Renderer displays process/app, state, last probe, last error code, architecture, and policy generation. It must not expose HWND, mapping names, nonce, raw text, token, or internal Hook details. Use the existing non-modal alert bridge for blocks.

- [ ] **Step 4: Run UI, TypeScript, and production build**

```powershell
node scripts/test-im-text-status-ui.js
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
node src/electron/node_modules/vue-tsc/bin/vue-tsc.js -p src/electron/tsconfig.json --noEmit
node src/electron/node_modules/vite/bin/vite.js build
```

Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add scripts/test-im-text-status-ui.js src/electron/main/ipc/handler_registry.ts src/electron/preload/index.ts src/electron/renderer/src/types/global.d.ts src/electron/renderer/src/stores/dlp.ts src/electron/renderer/src/components/dlp/DlpStatus.vue src/electron/main/modules/security_alert_bridge.ts
git commit -m "feat: show IM text protection health"
```

---

### Task 10: Complete Synthetic End-to-End and Security Gates

**Files:**
- Create: `scripts/test-im-text-e2e.js`
- Modify: `docs/m1-vm-validation.md`
- Modify: `docs/engineering-memory.md`

**Interfaces:**
- Consumes all Phase 1 components.
- Produces a single executable acceptance command and evidence directory containing only redacted JSON summaries.

- [ ] **Step 1: Write the failing full-chain test**

The test starts Broker, launches the synthetic chat and isolated session agent, installs the Hook, applies policy generation 10, and proves:

```text
public text + Enter -> delivered once
sensitive text + Enter -> not delivered, compose text retained
sensitive text + Send button -> not delivered
public multiline + Ctrl+Enter -> newline, not send
Chinese IME committed sensitive text -> blocked
policy generation 11 allow override -> delivered once
agent crash -> Hook removed, health degraded, bounded restart
wrong signer/PID/create time -> no injection
logout/maintenance -> zero active hooks and agent stopped
```

After execution, recursively scan logs, audits, shared-cache dump tooling, crash output, and evidence JSON for known sensitive test literals; require zero matches.

- [ ] **Step 2: Run to verify RED**

```powershell
node scripts/test-im-text-e2e.js
```

Expected: integration setup or lifecycle assertion failure until all wiring is complete.

- [ ] **Step 3: Complete only missing integration wiring**

Fix wiring defects found by the end-to-end test without adding real-application selectors. Keep the synthetic descriptor embedded in test fixtures, not production defaults. Add exact VM validation steps to `m1-vm-validation.md` and record the capability and remaining real-app adapter requirement in `engineering-memory.md`.

- [ ] **Step 4: Run the complete Phase 1 gate**

```powershell
node scripts/test-im-text-protocol.js
node scripts/test-im-text-policy.js
node scripts/test-im-hook-protocol.js
node scripts/test-im-hook-native.js
node scripts/test-im-uia-provider.js
node scripts/test-im-agent-runtime.js
node scripts/test-im-broker-boundary.js
node scripts/test-im-packaging.js
node scripts/test-im-text-status-ui.js
node scripts/test-im-text-e2e.js
node scripts/test-broker-authorization.js
node scripts/test-client-self-protection.js
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-native.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-im-hook.ps1
node src/electron/node_modules/typescript/bin/tsc -p src/electron/tsconfig.main.json --noEmit
node src/electron/node_modules/vite/bin/vite.js build
git diff --check
```

Expected: all commands exit 0. Any environment-only skip must name the missing prerequisite and may not convert a behavior failure into a pass.

- [ ] **Step 5: Commit**

```powershell
git add scripts/test-im-text-e2e.js docs/m1-vm-validation.md docs/engineering-memory.md
git commit -m "test: validate IM text DLP hook foundation"
```

---

## Follow-Up Plan Boundary

After Phase 1 passes, select one real client and capture capability-probe evidence on a clean VM. A separate application-adapter plan must include the observed signed image paths, publishers, architectures, top-level classes, UIA control tree, editor patterns, send-button semantics, Enter/newline behavior, upgrade matrix, and failure fallback. No real application descriptor enters production based on guessed class names, labels, AutomationIds, or binary offsets.
