# EDR 内核与 Broker 传感器实施计划

> **给代理执行者：** 使用 `superpowers:executing-plans` 逐项实施，每个生产改动必须先有失败测试。

**目标：** 在 EDR V2 通道上完整发布进程、镜像、句柄、注册表、文件、网络和健康事件，并增加本地计划任务、WMI 与账户变化传感器。阶段内全部新规则保持 audit，不新增默认阻断。

**架构：** 复用现有回调所有者：`process_tracker` 发布进程生命周期，新增独立镜像通知模块，`protect.c` 的 Ob/Cm 回调发布句柄和注册表事件，MiniFilter/WFP 现有模块发布文件与网络事件。共享 record builder 只执行有界非分页复制。Broker 解码 TLV record、校验字符串边界并转换为统一 observation；轮询仅用于一致性校正。

**技术栈：** Windows Kernel C、MiniFilter、WFP、N-API C++17、TypeScript、PowerShell、Node.js contract tests、MSBuild/node-gyp。

---

### 任务 1：定义有界 record schema 与内核 builder

**文件：**

- 修改：`src/shared/edr_protocol.h`
- 新建：`src/kernel/edr/edr_record_builder.h`
- 新建：`src/kernel/edr/edr_record_builder.c`
- 修改：`src/kernel/PersonalSafer.vcxproj`
- 新建测试：`scripts/test-edr-sensor-contract.js`

- [ ] 先写失败合同，固定 record type、字符串编码、最大长度和 builder API。
- [ ] 定义 actor、image path、command line、target path、registry value、network endpoint、handle access、image load、file identity 和 health record。
- [ ] 所有字符串 record 使用 UTF-16 字节长度，不依赖 NUL；每个 record 总长度包含 8 字节 record 头。
- [ ] builder 只写入调用者提供的 1536 字节固定 buffer，溢出返回 `STATUS_BUFFER_TOO_SMALL`，不截断安全关键字段。
- [ ] 用编译期断言和 Node contract 验证布局，再运行内核 Release x64 构建。
- [ ] 提交：`feat(edr): define bounded sensor records`

### 任务 2：发布进程创建与退出事件

**文件：**

- 修改：`src/kernel/filter/process_tracker.c`
- 修改：`src/kernel/filter/process_tracker.h`
- 修改：`src/kernel/edr/edr_record_builder.*`
- 扩展测试：`scripts/test-edr-sensor-contract.js`

- [ ] 先写失败合同，要求现有 `ProcessTrackerProcessNotifyEx` 调用 V2 enqueue，且不注册第二个进程通知。
- [ ] 创建事件使用 critical 队列，记录 PID、父 PID、创建时间、镜像路径和有界命令行；退出事件记录同一创建时间和退出结果。
- [ ] 创建时间来自进程实例，不使用 PID 单独作为长期身份。无法取得可选命令行时仍发布事件，并设置缺失标志。
- [ ] 回调内不计算 hash、签名或访问网络；enqueue 失败只更新队列健康，不阻塞进程。
- [ ] 回调注销先停止生产，再清理进程表；DriverEntry 失败路径保持逆序释放。
- [ ] 运行合同、内核构建、PID 复用/基线运行时回归。
- [ ] 提交：`feat(edr): emit process lifecycle events`

### 任务 3：增加镜像与驱动加载传感器

**文件：**

- 新建：`src/kernel/edr/image_sensor.h`
- 新建：`src/kernel/edr/image_sensor.c`
- 修改：`src/kernel/driver.c`
- 修改：`src/kernel/PersonalSafer.vcxproj`
- 扩展测试：`scripts/test-edr-sensor-contract.js`

- [ ] 先写失败合同，要求 `PsSetLoadImageNotifyRoutine`/`PsRemoveLoadImageNotifyRoutine` 成对出现。
- [ ] 发布加载路径、基址、映像大小、目标 PID/创建时间、system-mode image 标志和可用的签名级别元数据。
- [ ] 驱动/system image 使用 critical，普通用户模块使用 normal；路径缺失仍发布带标志的事件。
- [ ] 注册失败把 `image_sensor` 标为 degraded，不允许静默声称 active。
- [ ] 注销后不得再访问队列；验证重复初始化、部分初始化失败和卸载顺序。
- [ ] 提交：`feat(edr): add image load sensor`

### 任务 4：扩展 Ob 回调发布句柄访问与内联裁决证据

**文件：**

- 修改：`src/kernel/core/protect.c`
- 修改：`src/kernel/core/protect.h`
- 扩展测试：`scripts/test-edr-sensor-contract.js`

- [ ] 先写失败合同，固定 process/thread create/duplicate、请求权限、最终权限、剥离权限、源/目标进程实例和结果字段。
- [ ] 复用现有唯一 `ObRegisterCallbacks`，不得再注册第二组冲突 altitude 回调。
- [ ] LSASS/凭据目标、跨进程 VM write/operation、create-thread 和 duplicate-handle 事件使用 critical；其余受关注访问使用 normal。
- [ ] 本阶段只保留现有产品自保裁决，新 EDR 句柄规则均 audit；记录“请求值”和“最终值”，避免把审计误写为已阻断。
- [ ] 系统、Broker 和签名管理旁路只影响裁决，不抑制必要审计。
- [ ] 提交：`feat(edr): emit process handle access events`

### 任务 5：扩展 Cm 回调发布注册表事件族

**文件：**

- 修改：`src/kernel/core/protect.c`
- 修改：`src/kernel/policy/policy_engine.*`
- 扩展测试：`scripts/test-edr-sensor-contract.js`

- [ ] 先写失败合同，覆盖 create/set/delete/rename/save-hive 操作和目标族分类。
- [ ] 复用现有唯一 `CmRegisterCallbackEx`；归一化并发布持久化、凭据、账户、恢复、防火墙和产品保护目标。
- [ ] 不持久化敏感注册表值正文；只发布类型、长度、受限摘要和规则需要的有界 token。
- [ ] 产品篡改、恢复抑制和凭据 hive 操作使用 critical；其他目标使用 normal。
- [ ] 本阶段不扩大阻断范围，保留现有 DLP/自保行为不变。
- [ ] 提交：`feat(edr): emit registry behavior events`

### 任务 6：适配 MiniFilter 与 WFP 文件/网络事件

**文件：**

- 修改：`src/kernel/filter/fltmgr.c`
- 修改：`src/kernel/filter/file_event.c`
- 修改：`src/kernel/network/ale_auth.c`
- 修改：`src/kernel/network/wfp_callout.c`
- 修改：`src/kernel/network/net_event.c`
- 扩展测试：`scripts/test-edr-sensor-contract.js`

- [ ] 先写失败合同，要求文件与网络模块写入稳定进程创建时间和 V2 record。
- [ ] 文件事件包含 operation、DOS/NT path、文件 ID、volume ID、大小、写入/删除/重命名结果和有界速率证据。
- [ ] 网络事件包含方向、协议、本地/远端地址端口、连接/监听/重定向/阻断结果和进程实例。
- [ ] 产品篡改、恢复数据、凭据文件、驱动文件和阻断结果使用 critical；普通遥测使用 normal。
- [ ] 不进行同步用户态等待，不复制网络正文或文件内容到 EDR 事件。
- [ ] 现有 DLP 队列、内容裁决和 WFP 策略回归全部通过。
- [ ] 提交：`feat(edr): adapt file and network sensors`

### 任务 7：严格解码 records 并使内核事件成为权威进程源

**文件：**

- 修改：`src/native/src/edr/event_reader.cpp`
- 修改：`src/electron/main/modules/edr_types.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 新建测试：`scripts/test-edr-record-decoder.js`
- 扩展测试：`scripts/test-edr-ingestion.js`、`scripts/test-edr-runtime.js`

- [ ] 先写畸形 record、奇数 UTF-16 长度、重复字段、未知字段、超界长度和 PID 复用失败测试。
- [ ] N-API 只做结构与编码校验，输出有界字段；未知 record 按长度跳过并保留计数。
- [ ] Broker 转换为统一 observation，进程创建/退出事件成为权威来源；一秒快照降为丢失校正和启动基线。
- [ ] 富化前比较事件创建时间与实际进程创建时间，拒绝 PID 复用实例。
- [ ] record 解析错误整条事件拒绝并把 capability 标为 degraded，不把部分字段送入规则引擎。
- [ ] 提交：`feat(edr): decode and correlate kernel sensor records`

### 任务 8：增加本地计划任务、WMI 和账户变化传感器

**文件：**

- 新建：`src/electron/main/modules/edr_local_sensors.ts`
- 修改：`src/electron/main/modules/edr_runtime.ts`
- 修改：`src/electron/main/modules/system_broker.ts`
- 新建测试：`scripts/test-edr-local-sensors.js`

- [ ] 先用 provider 注入写差异检测测试，不在测试中访问真实系统状态。
- [ ] 计划任务采集 action、author、principal、trigger、hidden 和 XML hash；WMI 采集 filter/consumer/binding 稳定标识；账户采集本地用户、管理员组、RDP 和认证包摘要。
- [ ] 启动只建立签名基线；后续差异输出 observation，并带行为主体可用性和最后成功序号。
- [ ] Windows API/COM 不可用分别标记 capability degraded/unsupported，不能让一个传感器拖停事件泵。
- [ ] 不存储密码、token、完整脚本正文或敏感注册表值。
- [ ] 提交：`feat(edr): add local persistence sensors`

### 任务 9：阶段二验证与中文证据

**文件：**

- 新建：`docs/validation/edr-sensors-2026-08-06.md`
- 修改：`docs/edr-implementation-2026-08-05.md`

- [ ] 运行协议、畸形输入、所有传感器、PID 复用、engine/runtime/Broker、主进程/Renderer TypeScript、原生和内核 Release x64 门禁。
- [ ] 运行进程/镜像/句柄/注册表风暴的可自动化模拟，记录队列深度、high-water 和 dropped。
- [ ] 运行全部现有 DLP/M3-M4 回归，确认旧 ABI 和行为不变。
- [ ] 中文证据只记录实际命令、退出码、产物哈希和能力状态；未运行的 Driver Verifier、真实攻击与 VM 矩阵明确列为未执行。
- [ ] `git diff --check` 与工作区范围检查通过。
- [ ] 提交：`docs(edr): record sensor validation`
