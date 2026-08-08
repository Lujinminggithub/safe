# EDR 本地传感器进程隔离设计

## 背景与根因

PersonalSafer SYSTEM Broker 以 `PersonalSafer.exe` 的 Electron Node 模式运行。当前 Broker 启动 EDR 本地传感器时，会在主进程中调用原生模块的 `captureSnapshot()`。该接口使用 `Napi::AsyncWorker` 执行 Task Scheduler、WMI、账户和持久化清单采集。

文件事件泵已经记录过同类约束：Electron Node 模式下，原生 `AsyncWorker` 在驱动启动后完成回调时可能导致进程以 `STATUS_BREAKPOINT (0x80000003)` 退出。本地传感器仍保留相同调用方式，因此 Broker 可能在控制管道短暂就绪后退出，服务回到停止状态，安装脚本最终在等待 `Running` 时超时。

本次修复不再依赖 SCM 重启掩盖主进程崩溃，而是移除 SYSTEM Broker 主进程中的本地快照原生异步工作。

## 目标

- SYSTEM Broker 主进程不直接调用本地传感器 `Napi::AsyncWorker`。
- 保留 Task/WMI、账户变更和跨重启持久化签名基线能力。
- 单次采集崩溃、超时或返回损坏数据时，Broker 服务和控制管道保持可用。
- 安装阶段 Broker 可快速进入并稳定保持 `Running`。
- 采集子进程只能执行本地快照操作，不能启动完整 Broker 或接受外部请求。

## 非目标

- 本次不重构全部原生异步接口。
- 本次不改变 EDR 规则、策略格式或控制台协议。
- 本次不引入独立 Node 运行时或新的常驻 Windows 服务。

## 组件边界

### SYSTEM Broker 主进程

主进程继续负责控制管道、策略应用、事件关联、响应协调和能力状态。它通过 `execFile` 启动同一受信任安装目录中的 `PersonalSafer.exe`，以 Electron Node 模式运行 `broker_entry.js --edr-local-snapshot-worker`。

主进程不得在打包 SYSTEM Broker 模式下调用原生 `captureSnapshot()`。开发模式可保留直接调用，以便现有单元测试和非打包调试使用。

### 快照采集子进程

子进程只执行以下流程：

1. 校验专用 worker 参数。
2. 加载打包目录中的 `personal_safer.node`。
3. 调用新增的同步接口 `captureSnapshotSync()`。
4. 将一个有界 JSON 快照写入标准输出。
5. 使用明确退出码结束。

子进程不初始化文件日志、不启动控制管道、不加载策略、不启动事件泵，也不接受任意方法名或脚本路径。

### 原生模块

保留现有 `captureSnapshot()`，避免破坏其他调用方；新增 `captureSnapshotSync()`，复用相同的 `Capture` 和 JS 序列化逻辑。同步调用只在隔离子进程中执行，因此耗时采集不会阻塞 Broker 主事件循环。

## 数据流

1. `EdrLocalSensors` 触发周期采集。
2. Broker 生成固定参数并启动受信任 worker，继承 LocalSystem 身份和受控运行环境。
3. worker 同步采集并向 stdout 输出单个 JSON 文档。
4. Broker 限制 stdout/stderr 大小，并在超时后终止 worker。
5. Broker 校验退出码、JSON 结构、字段上限和快照边界。
6. 有效快照进入现有差异计算、主体归因和签名基线流程。
7. 失败只将 `local_persistence_sensors` 标记为 `degraded`，不停止 Broker。

## 可靠性与安全约束

- worker 可执行文件、入口脚本和原生模块路径均从已安装资源目录推导，不接受策略或用户输入路径。
- 不使用 shell；通过参数数组调用 `execFile`，避免命令行注入。
- 单次采集默认超时 45 秒，最大 stdout 为 8 MiB，stderr 为 256 KiB。
- 同一时间最多存在一个采集 worker；上一轮未完成时跳过下一轮。
- worker 超时、异常退出、输出超限、空输出或 JSON 无效均作为单次采集失败。
- worker 继承服务宿主的 Job Object；服务停止时所有后代进程一并结束。
- Broker 启动不等待首次完整快照。控制管道建立并上报 `Running` 后再调度采集。
- 安装健康检查只依赖 Broker 控制面，不依赖本地快照采集成功。

## 诊断

Broker 服务日志增加以下边界信息：worker 启动、PID、完成耗时、退出码、超时、输出大小和解析错误。日志不得记录完整注册表值、WMI 内容或恢复数据。

安装脚本失败时同时输出最终 `sc queryex` 状态和 `broker-service.log` 的有界尾部，避免弹窗只显示最初的 `START_PENDING` 快照。

## 测试与验收

- 单元测试验证打包 SYSTEM Broker 不直接调用 `captureSnapshot()`。
- 单元测试验证 worker 命令只使用固定入口和参数数组。
- 单元测试覆盖成功、非零退出、超时、输出超限、无效 JSON和重复采集。
- 原生契约测试验证 `captureSnapshotSync()` 导出存在并返回与异步接口相同的结构。
- Broker 集成测试模拟 worker 崩溃，确认控制管道仍可响应 `agent.summary`。
- 构建产物检查确认 worker 入口、最新 Broker 分片和原生模块均进入安装包。
- VM 验收确认服务稳定保持 `Running`，安装健康检查成功，并完成至少一次 Task/WMI/持久化快照。

## 成功标准

安装脚本在 35 秒窗口内观察到稳定的 `Running` 状态并通过健康检查；即使本地传感器 worker 连续失败，Broker 服务也不得退出，客户端仍可连接控制管道，能力状态明确显示为降级并包含有界诊断原因。
