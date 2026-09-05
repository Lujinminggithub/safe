# EDR V2 协议与双优先级队列实施计划

> **给代理执行者：** 必须使用 `superpowers:subagent-driven-development`（推荐）或
> `superpowers:executing-plans` 逐项实施；步骤使用复选框跟踪。

**目标：** 新增不影响 DLP ABI 的 EDR V2 共享协议、critical/normal 队列、批量读取 IOCTL、原生解码和 Broker 健康状态。

**架构：** 单一共享头文件定义内核和用户态 ABI；驱动使用两个独立 nonpaged 固定环形队列；N-API 只校验并转换批次；Broker 把序号和丢失计数映射为 capability。本阶段不注册新传感器，也不执行阻断。

**技术栈：** Windows Kernel C、N-API C++17、TypeScript、Node.js contract tests、MSBuild/node-gyp。

---

### 任务 1：冻结共享 EDR V2 ABI

**文件：**
- 新建：`src/shared/edr_protocol.h`
- 修改：`src/kernel/PersonalSafer.vcxproj`
- 修改：`src/native/binding.gyp`
- 新建测试：`scripts/test-edr-v2-protocol.js`

- [ ] **步骤 1：先写失败的 ABI contract test**

测试读取共享头文件并断言 magic、版本、80 字节头部、8 字节 record 前缀、1536 字节载荷上限、16 条批次上限以及两个 include 使用方：

```js
const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const headerPath = resolve(root, 'src/shared/edr_protocol.h')
assert(existsSync(headerPath), '共享 EDR V2 头文件不存在')
const header = readFileSync(headerPath, 'utf8')
for (const token of [
  '#define PS_EDR_PROTOCOL_MAGIC 0x32524445UL',
  '#define PS_EDR_PROTOCOL_MAJOR 2',
  '#define PS_EDR_EVENT_HEADER_SIZE 80',
  '#define PS_EDR_RECORD_HEADER_SIZE 8',
  '#define PS_EDR_MAX_PAYLOAD_SIZE 1536',
  '#define PS_EDR_BATCH_MAX 16',
  'typedef struct _PS_EDR_EVENT_HEADER',
  'typedef struct _PS_EDR_EVENT_BATCH',
]) assert(header.includes(token), `ABI 缺少 ${token}`)
assert(readFileSync(resolve(root, 'src/kernel/PersonalSafer.vcxproj'), 'utf8').includes('..\\shared'))
assert(readFileSync(resolve(root, 'src/native/binding.gyp'), 'utf8').includes('../shared'))
```

- [ ] **步骤 2：运行测试并确认 RED**

运行：`node scripts/test-edr-v2-protocol.js`

预期：因 `src/shared/edr_protocol.h` 不存在而失败。

- [ ] **步骤 3：实现固定 ABI**

共享头文件使用 `#pragma pack(push, 1)`，定义 `PS_EDR_EVENT_HEADER`、`PS_EDR_RECORD_HEADER`、
`PS_EDR_EVENT_PACKET`、`PS_EDR_EVENT_BATCH`、`PS_EDR_QUEUE_STATS` 和枚举。固定头部字段依次为
magic、major/minor、headerSize、eventType、priority、outcome、flags、payloadSize、sequence、
monotonicTime、wallClockTime、processCreateTime、processId、parentProcessId、policyGeneration、
reserved、bootIdHash、checksum；编译期断言头部 80 字节、record 前缀 8 字节。

```c
#define PS_EDR_PROTOCOL_MAGIC 0x32524445UL
#define PS_EDR_PROTOCOL_MAJOR 2
#define PS_EDR_PROTOCOL_MINOR 0
#define PS_EDR_EVENT_HEADER_SIZE 80
#define PS_EDR_RECORD_HEADER_SIZE 8
#define PS_EDR_MAX_PAYLOAD_SIZE 1536
#define PS_EDR_BATCH_MAX 16

#pragma pack(push, 1)
typedef struct _PS_EDR_EVENT_HEADER {
    ULONG Magic;
    USHORT ProtocolMajor;
    USHORT ProtocolMinor;
    USHORT HeaderSize;
    USHORT EventType;
    UCHAR Priority;
    UCHAR Outcome;
    USHORT Flags;
    ULONG PayloadSize;
    ULONGLONG Sequence;
    ULONGLONG MonotonicTime100ns;
    ULONGLONG WallClockTime100ns;
    ULONGLONG ProcessCreateTime100ns;
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG PolicyGeneration;
    ULONG Reserved;
    ULONGLONG BootIdHash;
    ULONG Checksum;
} PS_EDR_EVENT_HEADER;
typedef struct _PS_EDR_RECORD_HEADER {
    USHORT Type;
    USHORT Flags;
    ULONG Size;
} PS_EDR_RECORD_HEADER;
#pragma pack(pop)
```

内核和原生工程分别把 `src/shared` 加入 include 目录，禁止复制第二份 ABI 定义。

- [ ] **步骤 4：运行测试并确认 GREEN**

运行：`node scripts/test-edr-v2-protocol.js`

预期：输出 `EDR V2 protocol contract passed.`。

- [ ] **步骤 5：提交 ABI**

```powershell
git add src/shared/edr_protocol.h src/kernel/PersonalSafer.vcxproj src/native/binding.gyp scripts/test-edr-v2-protocol.js
git commit -m "feat(edr): define v2 event protocol"
```

### 任务 2：实现 critical/normal 双优先级队列

**文件：**
- 新建：`src/kernel/edr/edr_event_queue.h`
- 新建：`src/kernel/edr/edr_event_queue.c`
- 修改：`src/kernel/PersonalSafer.vcxproj`
- 扩展测试：`scripts/test-edr-v2-protocol.js`

- [ ] **步骤 1：先增加失败的队列 contract test**

```js
const queueHeader = readFileSync(resolve(root, 'src/kernel/edr/edr_event_queue.h'), 'utf8')
const queueSource = readFileSync(resolve(root, 'src/kernel/edr/edr_event_queue.c'), 'utf8')
for (const token of ['EDR_CRITICAL_QUEUE_CAPACITY 128', 'EDR_NORMAL_QUEUE_CAPACITY 512',
  'EdrEventQueueEnqueue', 'EdrEventQueueDequeueBatch', 'EdrEventQueueGetStats']) {
  assert(queueHeader.includes(token), `队列接口缺少 ${token}`)
}
assert(queueSource.includes('NonPagedPoolNx'))
assert(queueSource.includes('InterlockedIncrement64'))
```

- [ ] **步骤 2：运行并确认 RED**

运行：`node scripts/test-edr-v2-protocol.js`

预期：因 `edr_event_queue.h` 不存在而失败。

- [ ] **步骤 3：实现两个独立固定环形队列**

`EdrEventQueueInitialize` 分别分配 128 个 critical 和 512 个 normal packet；每个 ring 使用
独立 `KSPIN_LOCK`、head、tail、count、highWater 和 dropped。全局 sequence 使用
`InterlockedIncrement64`。enqueue 在目标 ring 满时只增加对应 dropped，不覆盖未消费事件。
dequeue 总是先取 critical，再取 normal，且最多返回 `PS_EDR_BATCH_MAX` 条。

```c
BOOLEAN EdrEventQueueEnqueue(
    _In_ UCHAR Priority,
    _In_ USHORT EventType,
    _In_reads_bytes_opt_(PayloadSize) const VOID* Payload,
    _In_ ULONG PayloadSize,
    _In_ const PS_EDR_EVENT_CONTEXT* Context);

ULONG EdrEventQueueDequeueBatch(
    _Out_ PPS_EDR_EVENT_BATCH Batch,
    _In_ ULONG OutputSize);
```

初始化失败必须释放已经分配的 ring；cleanup 先禁止 producer，再清空并释放 nonpaged 内存。

- [ ] **步骤 4：运行 contract test 和内核编译**

运行：

```powershell
node scripts/test-edr-v2-protocol.js
powershell -ExecutionPolicy Bypass -File scripts/build-kernel.ps1 -Configuration Release -Platform x64
```

预期：contract test 通过；`PersonalSafer.sys` Release x64 编译通过。

- [ ] **步骤 5：提交队列**

```powershell
git add src/kernel/edr/edr_event_queue.h src/kernel/edr/edr_event_queue.c src/kernel/PersonalSafer.vcxproj scripts/test-edr-v2-protocol.js
git commit -m "feat(edr): add priority kernel event queues"
```

### 任务 3：增加批量读取和健康 IOCTL

**文件：**
- 修改：`src/kernel/ioctls.h`
- 修改：`src/kernel/device.c`
- 修改：`src/native/src/dlp/ps_shared.h`
- 扩展测试：`scripts/test-edr-v2-protocol.js`

- [ ] **步骤 1：先写失败的 IOCTL contract**

```js
const ioctls = readFileSync(resolve(root, 'src/kernel/ioctls.h'), 'utf8')
const mirror = readFileSync(resolve(root, 'src/native/src/dlp/ps_shared.h'), 'utf8')
for (const token of ['IOCTL_PS_EDR_EVENT_BATCH', 'IOCTL_PS_EDR_QUEUE_STATS']) {
  assert(ioctls.includes(token), `内核 IOCTL 缺少 ${token}`)
  assert(mirror.includes(token), `用户态镜像缺少 ${token}`)
}
```

- [ ] **步骤 2：运行并确认 RED**

运行：`node scripts/test-edr-v2-protocol.js`

预期：缺少 `IOCTL_PS_EDR_EVENT_BATCH`。

- [ ] **步骤 3：实现只读 IOCTL**

在既有 `0x816` 后追加 `0x817` 和 `0x818`，均使用 `PS_READ_CTL`。设备分派先验证 output buffer
至少能够容纳 batch/stats，再调用队列 API；不接受输入 payload，不修改旧 DLP IOCTL 编号。

```c
#define IOCTL_PS_EDR_EVENT_BATCH PS_READ_CTL(0x817)
#define IOCTL_PS_EDR_QUEUE_STATS PS_READ_CTL(0x818)
```

错误返回 `STATUS_BUFFER_TOO_SMALL` 或 `STATUS_INVALID_DEVICE_STATE`，成功时精确设置
`Irp->IoStatus.Information`。

- [ ] **步骤 4：运行 contract test 和内核编译**

运行同任务 2 步骤 4，预期全部通过。

- [ ] **步骤 5：提交 IOCTL**

```powershell
git add src/kernel/ioctls.h src/kernel/device.c src/native/src/dlp/ps_shared.h scripts/test-edr-v2-protocol.js
git commit -m "feat(edr): expose v2 event batch ioctls"
```

### 任务 4：实现 N-API 批量读取和严格解码

**文件：**
- 新建：`src/native/src/edr/event_reader.h`
- 新建：`src/native/src/edr/event_reader.cpp`
- 修改：`src/native/src/native_entry.cpp`
- 修改：`src/native/binding.gyp`
- 修改：`src/electron/main/modules/native_loader.ts`
- 新建测试：`scripts/test-edr-event-reader.js`

- [ ] **步骤 1：先写失败的原生导出 contract**

```js
const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')
const root = resolve(__dirname, '..')
const source = resolve(root, 'src/native/src/edr/event_reader.cpp')
assert(existsSync(source), 'event_reader.cpp 不存在')
const entry = readFileSync(resolve(root, 'src/native/src/native_entry.cpp'), 'utf8')
assert(entry.includes('InitEdrEventReaderAddon'))
const loader = readFileSync(resolve(root, 'src/electron/main/modules/native_loader.ts'), 'utf8')
assert(loader.includes('readEventBatch'))
assert(loader.includes('getQueueStats'))
```

- [ ] **步骤 2：运行并确认 RED**

运行：`node scripts/test-edr-event-reader.js`

预期：`event_reader.cpp` 不存在。

- [ ] **步骤 3：实现读取和解码**

`readEventBatch()` 调用 `IOCTL_PS_EDR_EVENT_BATCH`，逐条验证 magic、major、headerSize、
payloadSize、batch count、总 buffer 边界和 record size；非法批次抛出稳定错误码
`EDR_EVENT_BATCH_INVALID`，不得返回部分已解析结果。64 位值作为 decimal string 返回，避免
JavaScript 精度丢失。`getQueueStats()` 返回两个队列的 depth/capacity/dropped/highWater 和
最后 sequence。

```cpp
Napi::Object InitEdrEventReaderAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("readEventBatch", Napi::Function::New(env, ReadEventBatch));
    exports.Set("getQueueStats", Napi::Function::New(env, GetQueueStats));
    return exports;
}
```

- [ ] **步骤 4：构建原生模块并运行 smoke test**

运行：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-native.ps1
node scripts/test-edr-event-reader.js
node scripts/test-edr-process-sensor.js
```

预期：新导出存在；未加载驱动时返回稳定 unavailable 状态；原有 process sensor smoke 保持通过。

- [ ] **步骤 5：提交原生读取器**

```powershell
git add src/native/src/edr/event_reader.h src/native/src/edr/event_reader.cpp src/native/src/native_entry.cpp src/native/binding.gyp src/electron/main/modules/native_loader.ts scripts/test-edr-event-reader.js
git commit -m "feat(edr): add native v2 event reader"
```

### 任务 5：接入 Broker 序号与队列健康状态

**文件：**
- 新建：`src/electron/main/modules/edr_ingestion.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 修改：`src/electron/main/modules/edr_types.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 新建测试：`scripts/test-edr-ingestion.js`

- [ ] **步骤 1：先写失败的摄取测试**

测试编译 `edr_ingestion.ts`，输入 sequence `1,2,2,4`，断言重复事件只处理一次、gap 为 1、
capability 为 degraded；输入连续序号且 dropped 为 0 时恢复 active。

```js
const ingestion = new EdrIngestion()
assert.equal(ingestion.accept({ sequence: '1' }).accepted, true)
assert.equal(ingestion.accept({ sequence: '2' }).accepted, true)
assert.equal(ingestion.accept({ sequence: '2' }).accepted, false)
assert.deepEqual(ingestion.accept({ sequence: '4' }), { accepted: true, lost: 1 })
assert.equal(ingestion.health({ criticalDropped: '0', normalDropped: '3' }).state, 'degraded')
```

- [ ] **步骤 2：运行并确认 RED**

运行：`node scripts/test-edr-ingestion.js`

预期：`EdrIngestion` 不存在。

- [ ] **步骤 3：实现摄取状态机**

`EdrIngestion` 使用 `bigint` 比较 decimal sequence，拒绝重复和倒序，记录 gap、malformed 和
驱动 dropped。Broker event pump 每批先更新健康，再把 accepted event 转换为 observation。
本阶段尚无新 producer，因此正常状态可以是 active 且批次为空。

- [ ] **步骤 4：运行阶段测试与回归**

运行：

```powershell
node scripts/test-edr-ingestion.js
node scripts/test-edr-engine.js
node scripts/test-edr-runtime.js
node scripts/test-broker-protocol.js
node scripts/test-edr-ui-mode.js
```

预期：全部通过，`edr.status` 出现 `event_transport` capability。

- [ ] **步骤 5：提交 Broker 摄取**

```powershell
git add src/electron/main/modules/edr_ingestion.ts src/electron/main/modules/edr_runtime.ts src/electron/main/modules/edr_types.ts src/electron/main/modules/system_broker.ts scripts/test-edr-ingestion.js
git commit -m "feat(edr): track v2 event transport health"
```

### 任务 6：阶段一完整验证与中文证据

**文件：**
- 新建：`docs/validation/edr-v2-protocol-2026-08-06.md`
- 修改：`docs/edr-implementation-2026-08-05.md`

- [ ] **步骤 1：运行全量阶段门禁**

运行协议、摄取、EDR engine/runtime/UI、Broker、主进程 TypeScript、Renderer TypeScript、原生
Release x64、内核 Release x64、kernel stack frame 和既有 DLP 回归门禁。任何失败都必须先修复，
不能在证据文档中标记通过。

- [ ] **步骤 2：记录实际证据**

中文文档记录命令、退出码、ABI 尺寸、队列容量、内核/原生哈希、已执行门禁和未执行的真实
环境项目。不得写入未执行的 Driver Verifier 或 VM 结论。

- [ ] **步骤 3：最终差异检查**

运行：

```powershell
git diff --check
git status --short --branch
```

预期：无 whitespace 错误，只包含阶段一文档变更。

- [ ] **步骤 4：提交阶段一证据**

```powershell
git add docs/validation/edr-v2-protocol-2026-08-06.md docs/edr-implementation-2026-08-05.md
git commit -m "docs(edr): record v2 protocol validation"
```

