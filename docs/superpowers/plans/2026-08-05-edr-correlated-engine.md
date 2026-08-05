# PersonalSafer Correlated EDR Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an EDR-mode PersonalSafer build with a stable process graph, correlated behavior rules, broker persistence/API, attack findings and an EDR posture UI while hiding DLP and audit pages.

**Architecture:** A pure TypeScript correlation engine consumes normalized process, file and network observations. A Windows native Toolhelp snapshot supplies process identity without changing the kernel ABI in the first slice. The SYSTEM broker owns sensor polling, persistence and response state; Electron IPC exposes EDR status/findings to a renderer that no longer imports DLP or audit screens.

**Tech Stack:** TypeScript, Electron 28, Vue 3, Pinia, Node N-API C++17, Windows Toolhelp/Process APIs, existing MiniFilter/WFP event pump, Node script regression gates.

---

### Task 1: Pure EDR event model and process graph

**Files:**
- Create: `src/electron/main/modules/edr_types.ts`
- Create: `src/electron/main/modules/edr_engine.ts`
- Create: `scripts/test-edr-engine.js`

- [ ] **Step 1: Write the failing engine test**

Create a test that imports compiled `edr_engine.js`, supplies process snapshots with PID
reuse, asserts distinct `pid:createTime` keys and validates bounded node retention.

```js
const engine = new EdrEngine({ maxProcesses: 3, maxFindings: 20 })
engine.reconcileProcesses([{ pid: 42, parentPid: 1, createTimeMs: 100, imagePath: 'C:\\a.exe' }], 100)
engine.reconcileProcesses([{ pid: 42, parentPid: 1, createTimeMs: 200, imagePath: 'C:\\b.exe' }], 200)
assert(engine.getProcess('42:100').state === 'exited')
assert(engine.getProcess('42:200').state === 'running')
```

- [ ] **Step 2: Run the test and verify RED**

Run `node scripts/test-edr-engine.js` after Vite compilation. Expected failure:
`Cannot find module .../edr_engine.js`.

- [ ] **Step 3: Implement versioned types and bounded process graph**

Define `EdrProcessSnapshot`, `EdrObservation`, `EdrFinding`, `EdrRuleConfig`,
`EdrCapability`, `EdrStatus` and `EdrPolicy`. Implement stable keys, snapshot reconciliation,
parent lookup, bounded process/finding storage and explicit capability state.

- [ ] **Step 4: Run test and verify GREEN**

Run Vite build followed by `node scripts/test-edr-engine.js`. Expected: stable process graph
tests pass with no assertion failures.

- [ ] **Step 5: Commit**

Commit message: `feat(edr): add stable process graph and event model`.

### Task 2: P0/P1 correlated rule pack

**Files:**
- Modify: `src/electron/main/modules/edr_engine.ts`
- Modify: `src/electron/main/modules/edr_types.ts`
- Modify: `scripts/test-edr-engine.js`

- [ ] **Step 1: Add failing behavior tests**

Cover `EDR-PROC-001`, `EDR-PROC-002`, `EDR-DEF-001`, `EDR-RANSOM-001`,
`EDR-EXFIL-001`, exception precedence, incident cooldown and distinct-file thresholds.
Use real engine inputs, not method mocks.

- [ ] **Step 2: Run and verify failures identify missing rules**

Run `node scripts/test-edr-engine.js`. Expected: finding assertions fail because no rule
evaluators exist.

- [ ] **Step 3: Implement minimal evaluators**

Normalize case-insensitive Windows paths and basenames. Treat Temp, Downloads, browser/IM
cache and AppData subtrees as user-writable. Require multi-attribute exceptions. Maintain a
rolling file mutation window keyed by process instance and emit one deduplicated incident
per rule/process/target window.

- [ ] **Step 4: Run and verify all engine tests pass**

Expected output: `EDR engine tests passed.`

- [ ] **Step 5: Commit**

Commit message: `feat(edr): add correlated endpoint rule pack`.

### Task 3: Native process snapshot sensor

**Files:**
- Create: `src/native/src/edr/process_sensor.cpp`
- Modify: `src/native/src/native_entry.cpp`
- Modify: `src/native/binding.gyp`
- Modify: `src/electron/main/modules/native_loader.ts`
- Create: `scripts/test-edr-process-sensor.js`

- [ ] **Step 1: Add failing source/API contract test**

Assert the native registry exposes `edr.process_sensor.enumerateProcesses`, binding.gyp
compiles the source, and the native loader fallback has the same API.

- [ ] **Step 2: Run and verify RED**

Run `node scripts/test-edr-process-sensor.js`. Expected: missing `edr` registry/source API.

- [ ] **Step 3: Implement process enumeration**

Use `CreateToolhelp32Snapshot`, `Process32FirstW/Process32NextW`,
`QueryFullProcessImageNameW` and `GetProcessTimes`. Return bounded objects with PID,
parent PID, create time, image path and process name. Access-denied entries retain PID,
parent and basename and set `available: false` with `errorCode`.

- [ ] **Step 4: Build native addon and run the sensor contract/smoke test**

Run `scripts/build-native.ps1`, then `node scripts/test-edr-process-sensor.js`. Expected:
contract passes and current process appears in enumeration on Windows.

- [ ] **Step 5: Commit**

Commit message: `feat(edr): add native process snapshot sensor`.

### Task 4: Broker integration, persistence and protocol

**Files:**
- Create: `src/electron/main/modules/edr_runtime.ts`
- Create: `src/electron/main/modules/edr_store.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Modify: `src/electron/main/modules/broker_protocol.ts`
- Modify: `src/electron/main/modules/dlp_events.ts`
- Create: `scripts/test-edr-runtime.js`
- Modify: `scripts/test-broker-protocol.js`

- [ ] **Step 1: Write failing runtime/protocol tests**

Test process snapshot reconciliation, file/network observation ingestion, bounded journal
reload, atomic policy validation and broker method allowlisting for `edr.status`,
`edr.findings`, `edr.policy.get`, `edr.policy.set` and `edr.findings.clear`.

- [ ] **Step 2: Run and verify RED**

Expected failures: missing runtime/store modules and broker methods.

- [ ] **Step 3: Implement runtime and journal**

Poll native processes every second in broker mode, enrich only new process keys, feed
existing raw file/network events to the EDR engine, persist findings to a bounded JSONL
journal, and publish honest active/degraded/unsupported capabilities. Reject malformed or
rollback policy generations before changing active state.

- [ ] **Step 4: Add broker methods and verify GREEN**

Run compiled runtime test and broker protocol test. Expected: both pass; unknown methods
remain rejected.

- [ ] **Step 5: Commit**

Commit message: `feat(edr): integrate broker correlation and persistence`.

### Task 5: Electron IPC and EDR renderer

**Files:**
- Create: `src/electron/renderer/src/stores/edr.ts`
- Create: `src/electron/renderer/src/components/edr/EdrStatus.vue`
- Modify: `src/electron/main/ipc/handler_registry.ts`
- Modify: `src/electron/preload/index.ts`
- Modify: `src/electron/renderer/src/types/global.d.ts`
- Modify: `src/electron/renderer/src/App.vue`
- Create: `scripts/test-edr-ui-mode.js`

- [ ] **Step 1: Write failing UI/API source test**

Assert App.vue imports/mounts EDR, contains only monitor/EDR tab values, and contains no
DLP/audit component/store imports or tab values. Assert preload/types/handlers expose the
EDR status, findings, policy and clear operations.

- [ ] **Step 2: Run and verify RED**

Expected: test fails on current DLP/audit imports and missing EDR APIs.

- [ ] **Step 3: Implement EDR UI mode**

Remove DLP/audit imports and tabs from App.vue. Add a dense operational EDR page with
health strip, severity counters, sensor capability table, rule modes and recent incident
table. Keep alerts themed and rename default alert copy from DLP to endpoint protection.

- [ ] **Step 4: Run UI source test and TypeScript build**

Expected: UI source test passes and Vite reports no TypeScript/build errors.

- [ ] **Step 5: Commit**

Commit message: `feat(edr): add posture UI and hide DLP audit pages`.

### Task 6: Regression, production build and release evidence

**Files:**
- Modify: `docs/hardening/galaxy-edr-2026-08-05/hardening.md`
- Create: `docs/edr-implementation-2026-08-05.md`

- [ ] **Step 1: Run focused EDR tests**

Run the engine, process sensor, runtime, broker protocol and UI mode tests. Expected: all
pass.

- [ ] **Step 2: Run existing regression gates**

Run policy store, content scanner, network refresh, screenshot, startup isolation,
outbound recovery and M3/M4 foundation scripts. Record every result without converting
environment-only failures into passes.

- [ ] **Step 3: Build native/kernel/electron production artifacts**

Run the existing native and kernel build scripts where toolchains are present, then the
full Electron production build and packaged-driver verification.

- [ ] **Step 4: Write implementation evidence**

Document implemented/active/degraded/unsupported capabilities, tests, installer path and
SHA-256. Do not mark proposal-only rules implemented.

- [ ] **Step 5: Commit**

Commit message: `build(edr): verify correlated protection release`.
