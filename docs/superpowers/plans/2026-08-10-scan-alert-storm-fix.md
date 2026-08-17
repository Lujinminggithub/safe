# 扫描等待与提醒风暴修复实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 消除永远处于 queued 的扫描任务，并让客户端只对真实处置事件进行有界提醒。

**Architecture:** 扫描协调器拥有任务终态，broker 负责创建前预检，渲染层只展示 broker 返回的真实状态。通知桥按处置结果过滤，并按应用、目标和结果做 30 秒语义去重；EDR 引擎只对受保护安装路径中的产品身份和可验证的 Windows 维护子进程应用自抑制。

**Tech Stack:** TypeScript、Electron IPC、Vue/Pinia、Node.js 行为测试。

---

### Task 1: 扫描任务状态机

**Files:**
- Modify: `scripts/test-malware-scan-coordinator.js`
- Modify: `src/electron/main/modules/malware_scan_coordinator.ts`
- Modify: `src/electron/main/modules/system_broker.ts`

- [ ] 在测试中创建不可用引擎，断言 `run()` 返回 `failed`、写入 `MALWARE_ENGINE_UNAVAILABLE` 和完成时间。
- [ ] 运行 `node scripts/test-malware-scan-coordinator.js`，确认当前实现因直接抛异常而失败。
- [ ] 将引擎检查纳入任务状态机错误处理，并在 broker 创建任务前拒绝不可用引擎。
- [ ] 重跑测试，确认历史 queued 任务重启后也能收敛到终态。

### Task 2: 客户端扫描错误状态

**Files:**
- Modify: `scripts/test-client-home-contract.js`
- Modify: `src/electron/renderer/src/stores/scanner.ts`
- Modify: `src/electron/renderer/src/components/home/SecurityHome.vue`

- [ ] 先断言客户端必须区分 `MALWARE_ENGINE_UNAVAILABLE` 与普通失败。
- [ ] 确认测试在当前通用错误实现上失败。
- [ ] 保留 IPC 错误码并展示“扫描组件不可用，请检查 Microsoft Defender/AMSI”。
- [ ] 验证失败任务不再被 `running` 判定为等待扫描。

### Task 3: 提醒过滤与时间窗聚合

**Files:**
- Modify: `scripts/test-security-alert-bridge.js`
- Modify: `src/electron/main/modules/security_alert_bridge.ts`

- [ ] 先断言 high/critical + observed 不弹窗，真实 blocked/contained/failed 仍弹窗。
- [ ] 先断言不同 finding ID 但相同应用、目标、结果在 30 秒内只提醒一次。
- [ ] 确认两项断言在当前实现上失败。
- [ ] 实现处置结果过滤和语义冷却键，不改变风险事件列表持久化。
- [ ] 重跑通知桥测试。

### Task 4: 产品可信链自抑制

**Files:**
- Modify: `scripts/test-edr-product-self-suppression.js`
- Modify: `src/electron/main/modules/edr_engine.ts`
- Modify: `src/electron/main/modules/system_broker.ts`

- [ ] 增加测试：受保护安装路径中的产品进程不自报；同名临时路径仍命中；Windows 签名直系维护子进程不自报；非 Windows 或未签名子进程仍检测。
- [ ] 确认当前只接受“签名产品本体”的实现不能满足测试。
- [ ] 以启动时固定的产品路径/哈希作为根身份，并对最多两级 Windows 签名子进程传播内部维护信任。
- [ ] 重跑 EDR 引擎、产品自抑制与响应集成测试。

### Task 5: 验证与构建

**Files:**
- Verify: `src/electron/tsconfig.main.json`
- Build: `dist/PersonalSafer Setup 1.0.0.1.exe`

- [ ] 运行扫描、通知、EDR runtime、agent view 和存储回归测试。
- [ ] 运行主进程 TypeScript 检查及 Vite/electron-builder 完整构建。
- [ ] 从 app.asar 验证错误码、提醒过滤及可信链逻辑已进入产物。
- [ ] 输出安装包大小与 SHA-256。

说明：当前工作树包含用户已有改动，本计划不自动提交或整理无关文件。
