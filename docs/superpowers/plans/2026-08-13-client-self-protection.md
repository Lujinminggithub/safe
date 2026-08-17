# PersonalSafer 客户端自保护实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将安装目录、产品进程和客户端可用性收敛为仅经授权维护才能解除的自保护闭环，并生成可供 VM 验证的安装包。

**Architecture:** 复用现有 MiniFilter、`ObRegisterCallbacks`、注册表回调、保护状态机和 SYSTEM Broker。驱动固定保护安装目录、驱动文件、服务注册表项和产品进程，Broker 负责活动会话监护，现有在线/离线/可信升级授权链负责唯一维护入口。不使用 NTFS ACL 作为自保护手段。

**Tech Stack:** Windows MiniFilter/WDK C、Windows Service/C++17、NSIS、Electron、Node.js 合同测试、MSBuild。

---

### Task 1: 建立自保护合同门禁

**Files:**
- Create: `scripts/test-client-self-protection.js`
- Modify: `scripts/test-native-maintenance-unload.js`

- [ ] 编写失败测试，要求驱动优先拦截产品目录、驱动文件和服务注册表变更，服务具有客户端监护循环，普通 STOP 被拒绝，维护路径暂停并恢复监护。
- [ ] 运行 `node scripts/test-client-self-protection.js`，确认因上述能力缺失而失败。
- [ ] 保持测试只验证公开合同和真实源码边界，不用字符串替代可执行行为测试能够覆盖的部分。

### Task 2: 内核目录保护

**Files:**
- Modify: `src/kernel/core/protect.c`
- Modify: `src/kernel/core/protect.h`
- Modify: `src/kernel/filter/fltmgr.c`
- Modify: `src/kernel/common/shared_types.h`
- Test: `scripts/test-client-self-protection.js`

- [ ] 添加失败合同，覆盖 create 覆盖、write/append、delete disposition、rename/link、EOF 截断、安全描述符写和可写 section。
- [ ] 将初始化安装目录、驱动文件和产品映像固定到保护上下文，锁定后不得由普通列表更新移除。
- [ ] 在 MiniFilter 最前置路径执行规范化目录匹配；只有已登记维护 PID 且维护窗口有效时放行。
- [ ] 对内核模式变更请求取消全局放行，按可信维护主体判断；保留文件系统自身必要操作的窄例外。
- [ ] 编译驱动并运行合同测试、签名验证和 Driver Verifier VM 矩阵。

### Task 3: 进程防杀和服务控制

**Files:**
- Modify: `src/kernel/core/protect.c`
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `scripts/test-edr-maintenance-scope.js`
- Modify: `scripts/test-native-maintenance-unload.js`

- [ ] 添加失败用例，验证普通 SYSTEM/管理员调用者同样被剥离危险句柄权限，只有维护 PID 在有效窗口可操作。
- [ ] 将维护例外绑定登记 PID、映像和保护状态；进程退出立即清理。
- [ ] 普通 `SERVICE_CONTROL_STOP` 返回拒绝且不触发停止事件；关机和内部授权维护仍可停止。
- [ ] 运行进程、维护范围和卸载合同测试，确认合法卸载/升级未回归。

### Task 4: SYSTEM Broker 客户端监护

**Files:**
- Modify: `src/native/src/broker/client_autostart.h`
- Modify: `src/native/src/broker/client_autostart.cpp`
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `scripts/test-client-autostart.js`
- Test: `scripts/test-client-self-protection.js`

- [ ] 添加失败用例，验证活动会话实例缺失后重启、完整映像路径匹配、崩溃退避、稳定期复位、维护/关机暂停。
- [ ] 抽取活动会话进程发现与启动接口，返回可监控的进程句柄和创建时间。
- [ ] 在 Broker service loop 中同时等待 stop、broker child 和客户端监护计时器；客户端退出不再导致 Broker 服务退出。
- [ ] 聚合崩溃健康日志，避免风险事件和弹窗风暴。
- [ ] 运行自启动、服务生命周期和 Broker authorization/protocol 合同。

### Task 5: 授权维护闭环

**Files:**
- Modify: `src/native/src/broker/uninstall_authorization.cpp`
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `src/electron/build/installer.nsh`
- Modify: `scripts/test-uninstall-installer-gate.js`
- Modify: `scripts/test-trusted-upgrade-ticket.js`

- [ ] 添加失败用例，验证一次性授权在文件修改前消费，监护先暂停，维护 PID 再登记，结束时重锁驱动并恢复监护。
- [ ] 将恢复动作放入统一清理路径，覆盖成功、进程崩溃、超时和掉电后重启修复。
- [ ] 确认 `product_uninstall` 与 `product_repair` 不能交叉使用，普通 `/S` 仍不能绕过。
- [ ] 运行卸载、离线恢复、可信升级和重放库门禁。

### Task 6: 构建和 VM 验收产物

**Files:**
- Modify: `src/electron/scripts/verify-native-broker.js`（仅当合同发现确定的句柄清理竞态）
- Output: `dist/PersonalSafer Setup 1.0.0.1.exe`
- Output: `dist/PersonalSafer Setup 1.0.0.1.psup`

- [ ] 重建驱动、原生模块和 Broker，运行所有原生合同及签名校验。
- [ ] 执行 Electron 完整构建，校验最终 EXE Authenticode、签名证书 pin、sidecar 安装器哈希和打包驱动签名。
- [ ] 在 VM 验证管理员终止、目录删除、非加载配置删除、客户端自动恢复、普通服务停止、授权卸载和可信升级。
- [ ] 记录 EXE/PSUP 的绝对路径、大小、SHA256、测试证书限制及未执行的 Driver Verifier 项。
