# Community Detection Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在不削弱 Defender/AMSI 主链的前提下，为个人使用场景增加可验证、可回滚的 YARA-X、Sigma、社区信誉和 ClamAV 扩展能力。

**Architecture:** 第三方内容先进入受限规则仓库，经清单、SHA-256、大小和许可证元数据校验后原子激活。YARA-X 与 ClamAV 均通过受约束的独立进程适配器执行；Sigma 只导入当前遥测可表达的 Windows 子集并默认审计；网络信誉转换为现有 WFP 可消费的本地域名/IP 集合。

**Tech Stack:** TypeScript、Node.js child_process、YARA-X `yr` CLI NDJSON、Sigma YAML/JSON 预编译输入、现有 Managed Policy 签名链、WFP 策略投影。

---

### Task 1: 规则仓库和 YARA-X provider

**Files:**
- Create: `src/electron/main/modules/community_rule_store.ts`
- Create: `src/electron/main/modules/yara_x_adapter.ts`
- Modify: `src/electron/main/modules/malware_types.ts`
- Modify: `src/electron/main/modules/policy_store.ts`
- Modify: `src/electron/main/modules/managed_policy_runtime.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Test: `scripts/test-yara-x-adapter.js`
- Test: `scripts/test-community-rule-store.js`

- [ ] 写失败测试，覆盖清单未知字段、路径逃逸、符号链接、哈希不匹配、规则总量上限和原子激活。
- [ ] 运行测试并确认因模块不存在而失败。
- [ ] 实现版本化规则清单、SHA-256 校验、暂存目录验证和当前版本原子切换。
- [ ] 写失败测试，覆盖 `yr.exe` 身份、NDJSON 解析、超时、输出上限、文件大小上限和 buffer 临时文件清理。
- [ ] 实现 `YaraXProcessMalwareEngine`，只使用参数数组启动隐藏子进程，不经过 shell。
- [ ] 将 `yara_x` provider 和受限配置接入策略标准化、托管策略字段白名单及 broker 装配。
- [ ] 运行两个定向测试和 TypeScript 检查。

### Task 2: Sigma Windows 子集导入

**Files:**
- Create: `src/electron/main/modules/sigma_rule_importer.ts`
- Create: `src/electron/main/modules/sigma_field_mapping.ts`
- Test: `scripts/test-sigma-rule-importer.js`

- [ ] 写失败测试，覆盖支持的 logsource、字段映射、条件拒绝、许可证/作者保留和默认 audit。
- [ ] 实现只接受预解析对象的安全导入器；YAML 解析留在控制台/更新工具边界。
- [ ] 将支持的 Sigma 选择器编译成 PersonalSafer 规则 IR，拒绝聚合、管道和无法映射字段。
- [ ] 运行定向测试并验证导入规则不会自动获得 block 权限。

### Task 3: 社区信誉导入

**Files:**
- Create: `src/electron/main/modules/community_reputation_importer.ts`
- Modify: `src/electron/main/modules/policy_store.ts`
- Test: `scripts/test-community-reputation-importer.js`

- [ ] 写失败测试，覆盖 URLhaus/ThreatFox 规范化、私网地址拒绝、去重、容量限制、过期和来源元数据。
- [ ] 实现离线数据导入器，输出当前 `webProtection` 可消费的域名/IP 集合。
- [ ] 接入信誉版本和有效期；过期时自动投影为空集合。
- [ ] 运行定向测试和 WFP 信誉现有门禁。

### Task 4: 可选 ClamAV 独立进程适配器

**Files:**
- Create: `src/electron/main/modules/clamav_process_adapter.ts`
- Modify: `src/electron/main/modules/malware_types.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Test: `scripts/test-clamav-process-adapter.js`

- [ ] 写失败测试，覆盖可执行文件验证、退出码映射、超时、输出上限和签名更新。
- [ ] 实现 `clamscan`/`freshclam` 独立进程适配器，不链接 `libclamav`。
- [ ] 仅在显式策略启用时装配，默认保持 Defender/AMSI。
- [ ] 运行定向测试和组合引擎回归测试。

### Task 5: 全量验证

- [ ] 运行新增测试并确认全部通过。
- [ ] 运行现有非视觉 JavaScript 门禁。
- [ ] 运行 `npx vue-tsc --noEmit`。
- [ ] 执行打包并验证规则目录只包含数据文件，不包含未经固定哈希的可执行内容。
- [ ] 记录必须在 VM 中完成的 YARA-X、ClamAV、EICAR、误报和性能验证项。

