# 托管终端基础版验证记录

日期：2026-08-08
分支：`codex/managed-agent`
验证 HEAD：`0f537941730f4b16e586dea90535129cc5a28485`

## 验证范围

本轮验证覆盖托管终端基础版的本地实现：统一策略契约与运行时投影、面向用户的 Agent 状态和安全事件 DTO、收敛后的产品 IPC 与 preload、三视图客户端界面、安全提示生产链、Broker 授权与服务恢复边界、客户端独立状态刷新、现有 EDR 回归、TypeScript/Vue 类型检查、原生 Release 重建、Vite 生产构建和 Windows NSIS 安装包构建。

验证开始时工作树干净。测试与构建使用工作区捆绑的 Node.js `v24.14.0`。所有结果均来自上述 HEAD 的本轮实际执行。

## 自动化结果

| 门禁 | 结果 | 摘要 |
| --- | --- | --- |
| `scripts/test-edr-*.js`（按文件名排序） | 通过 | 共 35 个，通过 35，失败 0 |
| `test-managed-policy-contract.js` | 通过 | 托管策略签名载荷、字段约束和运行时投影契约通过 |
| `test-agent-view-contract.js` | 通过 | 用户可见 Agent 状态和事件 DTO 契约通过 |
| `test-product-handler-registry.js` | 通过 | 产品 IPC 只暴露收敛后的只读能力 |
| `test-user-alert-sanitizer.js` | 通过 | 用户提示去除内部规则和原始证据字段 |
| `test-broker-protocol.js` | 通过 | Broker 协议 fuzz smoke 通过 |
| `test-icon-build-contract.js` | 通过 | 构建前品牌图标生成与配置契约通过 |
| `test-broker-authorization.js` | 通过 | UI 只读角色、HMAC、时窗、nonce 防重放、原生已知答案和 SCM 恢复契约通过 |
| `test-security-alert-bridge.js` | 通过 | 安全事件轮询、去重、严重性筛选和窗口提示生产链通过 |
| `test-product-window-lifecycle.js` | 通过 | 窗口加载、关闭和退出生命周期通过 |
| `test-tray-window-binding.js` | 通过 | 托盘与活动窗口绑定行为通过 |
| `test-agent-store-refresh.js` | 通过 | 状态和事件独立更新、错误隔离及 refresh 防重入通过 |

JavaScript 自动化合计 46 个，通过 46，失败 0。其中新增契约 11 个，通过 11，失败 0；`test-edr-ui-mode.js` 已包含在 35 个 EDR 测试中，不重复计数。原生 Rebuild 后再次执行 `test-broker-authorization.js` 和 `PersonalSaferBroker.exe --broker-auth-contract-test`，退出码均为 0。

## 类型检查与生产构建

| 门禁 | 退出码 | 结果 |
| --- | ---: | --- |
| 主进程与 preload：`tsc --noEmit -p tsconfig.main.json` | 0 | 通过 |
| Renderer：`vue-tsc --noEmit -p tsconfig.json` | 0 | 通过 |
| Renderer/main/preload：`vite build` | 0 | 通过 |
| 原生 `binding.sln /t:Rebuild /p:Configuration=Release /p:Platform=x64` | 0 | `PersonalSaferBroker.exe` 与 `personal_safer.node` 完整重建通过 |
| `install-broker-service.ps1` PowerShell Parser | 0 个错误 | 通过 |
| 标准安装包：`cmd.exe /c build-exe.cmd` | 0 | 通过 |

Vite 构建转换 44 个 Renderer 模块和 181 个 main 模块，并生成 preload。构建日志仅有 Vite CJS Node API 弃用提示；未出现缺少图标或使用 Electron 默认图标的警告。原生完整重建存在 `/std:c++20` 被项目配置覆盖为 `/std:c++17` 的编译器警告，但退出码为 0。安装包构建完成了品牌图标生成、驱动签名、Force Integrity 校验、运行时复制、NSIS 打包和包内驱动校验。

## 安装包

| 属性 | 值 |
| --- | --- |
| 路径 | `E:\project\safe\.worktrees\managed-agent\dist\PersonalSafer Setup 1.0.0.1.exe` |
| 大小 | 173753382 字节（165.70 MiB） |
| 最后写入时间 | 2026-08-08 02:07:50 +08:00 |
| SHA-256 | `E8D379179366826DDDAEF446B940D10F7EEF9FF96BC99B94AF3586B71DC81A65` |
| Authenticode | `NotSigned`，仅作为 VM 测试包，不是生产签名发布包 |

该安装包保留在 `dist` 目录，未在本机安装或运行。

包内 `resources/broker/PersonalSaferBroker.exe` 大小为 239104 字节，SHA-256 为 `8233666D9EABD22086D8231810EB139199431F0EE8025981DF5834A5389E8289`。包内 Broker 原生授权已知答案测试退出码为 0，包内安装脚本 PowerShell Parser 错误数为 0。

## 产品边界验证

直接从最终 `app.asar` 提取 `dist-electron/main/index.js` 和 `dist-electron/preload/index.js` 执行字符串门禁，结果如下：

- main 产物包含 `agent:get-summary` 和 `agent:get-events`，表明产品 handler 语义已进入最新入口；
- main 产物包含 `security:alert`，安全事件到用户提示的 producer 已进入最终包；
- main 产物不包含旧的 `registerHandlers` 或 `handler_registry` 入口标识；
- preload 产物包含 `agent:get-summary`、`agent:get-events` 和 `security:alert`；
- preload 产物中 `getPolicy`、`setPolicy`、`driver.load`、`quarantine`、`proxy:start`、`edr:`、`dlp:`、`audit:` 命中数均为 0；
- 产品 IPC、preload 和客户端界面未向终端用户暴露 DLP/EDR 策略编辑、驱动操作、隔离区或代理控制入口。

## Broker 与策略边界

- `PersonalSaferBroker` 仍是唯一 LocalSystem 权威主体；UI 进程只能匿名调用 `agent.summary` 和 `agent.events` 两个只读方法，特权方法在 dispatch 前拒绝未认证请求；
- 服务内部请求使用 32 字节密钥、HMAC-SHA256、60 秒时窗和 16 字节 nonce；已验证错误密钥、过期请求、重放和自报角色/PID 均不能进入副作用 handler；
- 原生服务创建的密钥文件采用受保护 ACL：SYSTEM 完全控制、Administrators 只读；密钥不写入服务日志；
- Broker 子进程以 suspended 状态创建，先绑定启用 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Job 再恢复；管道就绪校验绑定服务启动的子进程 PID，避免由旁路进程伪造 readiness；
- Broker 子进程自行退出即使退出码为 0 也映射为服务失败；显式服务停止仍视为正常停止；安装脚本启用三段 SCM recovery，并对非崩溃失败设置 `failureflag=1`；
- 托管策略 envelope 固定 `schemaVersion: 1`，执行前校验签名载荷、字段白名单、时间、最低 Agent 版本和 policy generation，再投影到 protection 与 detections 引擎；
- Renderer Agent store 的 summary 与 events 请求相互独立：任一失败不会吞掉另一侧成功结果；summary 失败会清除陈旧的“已保护”状态，events 失败保留最后一份安全快照，refresh 重入不会发起第二组请求。

## 已知未实现

以下内容不属于本次托管终端基础版本，仍是后续阶段，不能视为已经完成：

- 设备身份注册、设备证书签发和设备生命周期管理；
- 客户端与控制台之间的 WebSocket 长连接；
- HTTPS 短连接、断点续传和服务端确认；
- mTLS、证书轮换、吊销与恢复；
- 控制台策略签名、下发、回执和服务端审计闭环。

## 发布残余风险

- 最终 EXE 的 Authenticode 状态为 `NotSigned`。当前脚本使用测试证书签名并验证内核驱动，但没有生产代码签名证书用于 NSIS 安装程序；本产物只能用于 VM 验证，不能声称为生产可发布包。

## VM 手工验证清单

以下项目尚未在 VM 执行，因此保持未勾选：

- [ ] 全新安装 `PersonalSafer Setup 1.0.0.1.exe`，确认安装流程无报错且显示品牌图标；
- [ ] 从旧版本升级，确认客户端进程、Broker 服务和驱动按维护流程停止并恢复；
- [ ] 确认 `PersonalSaferBroker` 以 `LocalSystem` 运行且重启后自动启动；
- [ ] 启动客户端，确认无闪退、卡死或 DLP 误报弹窗；
- [ ] 确认客户端只显示安全概览、风险事件、设备状态三类用户视图；
- [ ] 断开控制台网络，确认界面进入受保护离线状态且本地保护继续工作；
- [ ] 触发一条可控安全事件，确认用户提示和事件列表不泄露规则 ID、证据 JSON 或策略细节；
- [ ] 重启系统，确认服务、驱动、客户端状态和本地事件均可恢复。
- [ ] 强制结束 Broker 子进程，确认服务报告失败并由 SCM recovery 重启；
- [ ] 让 Broker 子进程自行以退出码 0 结束，确认仍按服务失败处理并触发恢复；
- [ ] 显式停止 `PersonalSaferBroker`，确认服务正常停止且不触发异常恢复循环；
- [ ] 连续制造多次 Broker 失败，确认 5 秒、15 秒、60 秒恢复动作和 86400 秒重置周期符合配置；
