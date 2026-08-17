# EDR 本地传感器进程隔离实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将 Task/WMI/账户/持久化快照采集从 SYSTEM Broker 主进程隔离到短生命周期子进程，消除原生 `AsyncWorker` 导致 Broker 退出和安装超时的问题。

**Architecture:** 原生模块新增同步快照导出，专用 worker 模式只执行一次同步采集并输出 JSON。SYSTEM Broker 使用无 shell 的 `execFile` 调用固定安装入口，校验有界输出；worker 失败只降级传感器能力，不影响控制管道和服务状态。

**Tech Stack:** C++17、Node-API、TypeScript、Electron 28 Node 模式、Windows SCM、PowerShell、NSIS、Node `child_process.execFile`。

---

### Task 1: 隔离执行器与 worker 协议

**Files:**
- Create: `src/electron/main/modules/edr_local_sensor_process.ts`
- Create: `scripts/test-edr-local-sensor-process.js`
- Modify: `src/electron/main/broker_entry.ts`

- [ ] **Step 1: 编写失败测试**

测试通过 TypeScript 编译模块并注入假 `execFile`，覆盖成功 JSON、非零退出、超时、输出超限、无效 JSON 和并发复用；同时检查 worker 参数固定为 `--edr-local-snapshot-worker`，且 `shell` 为 `false`。

```js
const runner = new EdrLocalSensorProcess({
  executablePath: 'C:\\Program Files\\PersonalSafer\\PersonalSafer.exe',
  brokerEntryPath: 'C:\\Program Files\\PersonalSafer\\resources\\broker-runtime\\broker_entry.js',
  execFile: fakeExecFile,
})
assert.deepEqual(await runner.capture(false), validSnapshot)
await assert.rejects(() => runner.capture(false), /EDR_LOCAL_SENSOR_WORKER_TIMEOUT/)
```

- [ ] **Step 2: 运行测试确认 RED**

Run: `node scripts/test-edr-local-sensor-process.js`

Expected: FAIL，提示 `edr_local_sensor_process.ts` 或 `EdrLocalSensorProcess` 不存在。

- [ ] **Step 3: 实现最小隔离执行器**

实现固定参数数组、45 秒超时、8 MiB stdout、256 KiB stderr、单飞 Promise 和结构校验：

```ts
execFile(executablePath, [brokerEntryPath, '--edr-local-snapshot-worker', includeRecoveryBlobs ? '1' : '0'], {
  windowsHide: true,
  shell: false,
  timeout: 45_000,
  maxBuffer: 8 * 1024 * 1024,
  env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
}, callback)
```

`broker_entry.ts` 在初始化日志和 Broker 之前识别 worker 参数，调用同步快照入口，将单个 JSON 写入 stdout 后退出。

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `node scripts/test-edr-local-sensor-process.js`

Expected: `EDR local sensor process isolation tests passed.`

### Task 2: 原生同步快照接口

**Files:**
- Modify: `src/native/src/edr/local_sensor.cpp`
- Modify: `src/electron/main/modules/native_loader.ts`
- Modify: `scripts/test-edr-local-sensor-native.js`

- [ ] **Step 1: 扩展原生契约测试并确认 RED**

在测试中要求 `captureSnapshotSync` 存在并验证四个 section 的结构：

```js
assert.equal(typeof addon.edr.local_sensor.captureSnapshotSync, 'function')
const snapshot = addon.edr.local_sensor.captureSnapshotSync({ includeRecoveryBlobs: false })
for (const key of ['tasks', 'wmi', 'accounts', 'persistence']) assert(snapshot[key])
```

Run: `node scripts/test-edr-local-sensor-native.js`

Expected: FAIL，`captureSnapshotSync` 为 `undefined`。

- [ ] **Step 2: 提取共享序列化并新增同步导出**

将 `SnapshotWorker::OnOK()` 中的对象构造提取为 `JsSnapshot(Napi::Env, const Snapshot&)`，异步接口继续调用该函数；新增同步入口：

```cpp
Napi::Value CaptureSnapshotSync(const Napi::CallbackInfo& info) {
    const bool includeRecoveryBlobs = ParseIncludeRecoveryBlobs(info);
    Snapshot snapshot;
    Capture(snapshot, includeRecoveryBlobs);
    return JsSnapshot(info.Env(), snapshot);
}
```

在 `InitEdrLocalSensorAddon` 导出 `captureSnapshotSync`，并在 `NativeAddon` 类型中声明同步返回值。

- [ ] **Step 3: 重编原生模块并确认 GREEN**

Run: `cmake --build src/native/build --config Release --target personal_safer PersonalSaferBroker`

Run: `node scripts/test-edr-local-sensor-native.js`

Expected: 原生本地传感器契约通过。

### Task 3: Broker 切换与安装诊断

**Files:**
- Modify: `src/electron/main/modules/system_broker.ts`
- Modify: `src/electron/build/install-broker-service.ps1`
- Modify: `scripts/test-edr-local-sensors.js`
- Modify: `scripts/test-broker-authorization.js`

- [ ] **Step 1: 编写 Broker 边界失败测试**

要求打包 Broker 使用 `EdrLocalSensorProcess`，不得直接调用异步快照，并要求安装脚本在失败输出中包含最终 `queryex` 和服务日志尾部。

```js
assert(brokerText.includes('new EdrLocalSensorProcess'))
assert(!/packaged[\s\S]*captureSnapshot\(/.test(brokerText))
assert(installer.includes('broker-service.log tail'))
```

Run: `node scripts/test-edr-local-sensors.js && node scripts/test-broker-authorization.js`

Expected: FAIL，Broker 尚未切换，安装诊断尚未输出日志尾部。

- [ ] **Step 2: 切换打包 Broker 数据源**

`startEdrRuntime` 在打包模式构造单个 `EdrLocalSensorProcess`；`capture` 回调调用隔离执行器。非打包模式保留现有直接接口。worker 失败由 `EdrLocalSensors.poll()` 捕获并将能力标记为 `degraded`。

- [ ] **Step 3: 增强安装错误证据**

在 PowerShell catch 中保存 `Capture-Sc queryex` 返回文本，并读取 `C:\ProgramData\PersonalSafer\log\broker-service.log` 最后 40 行；输出总长度限制为 16 KiB，避免 NSIS 弹窗失控。

- [ ] **Step 4: 运行测试确认 GREEN**

Run: `node scripts/test-edr-local-sensors.js && node scripts/test-broker-authorization.js && node scripts/test-broker-protocol.js`

Expected: 三项测试全部通过。

### Task 4: 全量验证与安装包重构建

**Files:**
- Generated: `src/native/build/Release/personal_safer.node`
- Generated: `src/native/build/Release/PersonalSaferBroker.exe`
- Generated: `src/electron/native/personal_safer.node`
- Generated: `src/electron/broker/PersonalSaferBroker.exe`
- Generated: `dist/PersonalSafer Setup 1.0.0.1.exe`

- [ ] **Step 1: 同步原生产物并执行类型检查**

Run: `node src/electron/scripts/copy-native.js`

Run: `node src/electron/node_modules/vue-tsc/bin/vue-tsc.js --noEmit`

Expected: 复制最新 `.node` 和 Broker EXE，TypeScript 无错误。

- [ ] **Step 2: 运行自动化门禁**

Run: `node scripts/test-edr-local-sensor-process.js`

Run: `Get-ChildItem scripts/test-edr-*.js | ForEach-Object { node $_.FullName }`

Run: `node scripts/test-broker-authorization.js && node scripts/test-broker-protocol.js`

Expected: 所有测试退出码为 0。

- [ ] **Step 3: 构建安装包**

Run: `npm run build`（工作目录 `src/electron`）

Expected: 生成 `PersonalSafer Setup 1.0.0.1.exe`，并通过驱动产物校验。

- [ ] **Step 4: 校验归档和哈希**

检查安装包包含最新 `broker_entry.js`、对应 `system_broker-*.js`、`personal_safer.node`、`PersonalSaferBroker.exe`、规则 JSON 和安装脚本；计算 SHA-256，并确认 `git diff --check` 通过。

- [ ] **Step 5: VM 验收交接**

提供安装包绝对路径、大小和 SHA-256。VM 安装后检查 `sc.exe queryex PersonalSaferBroker` 为 `RUNNING`，并验证 `broker-service.log` 至少记录一次隔离 worker 完成或明确降级，且客户端可读取 `agent.summary`。
