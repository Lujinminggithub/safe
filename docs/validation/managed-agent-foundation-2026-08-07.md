# 托管终端基础版验证记录

日期：2026-08-07
分支：`codex/managed-agent`
验证 HEAD：`19ea2bf6e361f2f51d77fa5e8bda9a49b24070ec`

## 验证范围

本轮验证覆盖托管终端基础版的本地实现：统一策略契约与运行时投影、面向用户的 Agent 状态和安全事件 DTO、收敛后的产品 IPC 与 preload、三视图客户端界面、用户提示净化、现有 EDR 回归、TypeScript/Vue 类型检查、Vite 生产构建和 Windows NSIS 安装包构建。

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

新契约合计 6 个，通过 6，失败 0。`test-edr-ui-mode.js` 已包含在 35 个 EDR 测试中，不重复计数。

## 类型检查与生产构建

| 门禁 | 退出码 | 结果 |
| --- | ---: | --- |
| 主进程与 preload：`tsc --noEmit -p tsconfig.main.json` | 0 | 通过 |
| Renderer：`vue-tsc --noEmit -p tsconfig.json` | 0 | 通过 |
| Renderer/main/preload：`vite build` | 0 | 通过 |
| 标准安装包：`cmd.exe /c build-exe.cmd` | 0 | 通过 |

Vite 构建转换 43 个 Renderer 模块和 177 个 main 模块，并生成 preload。构建日志仅有 Vite CJS Node API 弃用提示；未出现缺少图标或使用 Electron 默认图标的警告。安装包构建完成了品牌图标生成、驱动签名、Force Integrity 校验、运行时复制、NSIS 打包和包内驱动校验。

## 安装包

| 属性 | 值 |
| --- | --- |
| 路径 | `E:\project\safe\.worktrees\managed-agent\dist\PersonalSafer Setup 1.0.0.1.exe` |
| 大小 | 162577259 字节（155.05 MiB） |
| 最后写入时间 | 2026-08-07 23:24:10 +08:00 |
| SHA-256 | `6035CE02A76609F517E8BBD1B34373A6AECF10E3D4632D804FB8ABE256EB513E` |

该安装包保留在 `dist` 目录，未在本机安装或运行。

## 产品边界验证

对本轮生成的 `dist-electron/main/index.js` 和 `dist-electron/preload/index.js` 执行字符串门禁，结果如下：

- main 产物包含 `agent:get-summary` 和 `agent:get-events`，表明产品 handler 语义已进入最新入口；
- main 产物不包含旧的 `registerHandlers` 或 `handler_registry` 入口标识；
- preload 产物包含 `agent:get-summary` 和 `agent:get-events`；
- preload 产物中 `getPolicy`、`setPolicy`、`driver.load`、`quarantine`、`proxy:start` 命中数均为 0；
- 产品 IPC、preload 和客户端界面未向终端用户暴露 DLP/EDR 策略编辑、驱动操作、隔离区或代理控制入口。

## 已知未实现

以下内容不属于本次托管终端基础版本，仍是后续阶段，不能视为已经完成：

- 设备身份注册、设备证书签发和设备生命周期管理；
- 客户端与控制台之间的 WebSocket 长连接；
- HTTPS 短连接、断点续传和服务端确认；
- mTLS、证书轮换、吊销与恢复；
- 控制台策略签名、下发、回执和服务端审计闭环。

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
