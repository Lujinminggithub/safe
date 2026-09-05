# PersonalSafer 策略权威与 JSON 规则包收敛实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**目标：** 让 LocalSystem Broker 成为本机策略的唯一读写权威，并将 EDR 可配置规则定义和默认参数从 TypeScript 迁移到经过严格校验与完整性约束的 JSON 规则包。

**架构：** 交互式 Electron 进程不再初始化或写入策略仓库，只通过只读 `agent.*` IPC 获取 Broker 聚合状态。Broker 启动时从安装资源加载内置 EDR 规则包，验证固定 schema、枚举、边界、唯一规则 ID 和 SHA-256 完整性后生成只读规则目录；运行时策略仍保存于 SYSTEM 拥有的机器目录。检测算法继续是受签名程序代码，JSON 不包含脚本、表达式或任意执行入口。

**技术栈：** TypeScript、Node.js `fs/path/crypto`、Electron/Vite、electron-builder、Node.js 契约测试。

---

### 任务 1：禁止 GUI 创建或维护策略镜像

**文件：**
- 修改：`scripts/test-edr-ui-mode.js`
- 修改：`src/electron/main/index.ts`

- [x] **步骤 1：编写失败门禁**

在 UI 模式契约中断言交互主进程不得导入或调用 `initializePolicyStore`，并继续断言产品 IPC 只暴露只读 `agent.*` 方法。

- [x] **步骤 2：运行测试确认失败**

运行：`node scripts/test-edr-ui-mode.js`

预期：失败并报告主进程仍初始化本地策略仓库。

- [x] **步骤 3：移除 GUI 策略初始化**

从 `index.ts` 删除 `policy_store` 导入和通用启动阶段的 `initializePolicyStore()`；SYSTEM Broker 继续在 `startSystemBroker()` 内初始化机器级策略。

- [x] **步骤 4：运行测试确认通过**

运行：`node scripts/test-edr-ui-mode.js`

预期：通过，GUI 启动不再创建 `%APPDATA%\PersonalSafer\config\policy.json`。

### 任务 2：建立严格的 JSON EDR 规则包

**文件：**
- 创建：`src/electron/rules/edr-rule-pack.v2.json`
- 创建：`src/electron/main/modules/edr_rule_pack.ts`
- 修改：`src/electron/main/modules/edr_rule_catalog.ts`
- 修改：`src/electron/main/modules/edr_engine.ts`
- 修改：`scripts/test-edr-rule-catalog.js`
- 修改：`scripts/test-edr-rule-matrix.js`

- [x] **步骤 1：先扩展规则目录测试**

测试必须证明规则包文件存在，默认阈值来自 JSON；重复 ID、未知字段、非法枚举、过宽数值、摘要不匹配和路径不存在均被拒绝。

- [x] **步骤 2：运行测试确认失败**

运行：`node scripts/test-edr-rule-catalog.js`

预期：失败并报告 JSON 规则包或加载器不存在。

- [x] **步骤 3：实现规则包 schema 与加载器**

规则包固定包含 `schemaVersion`、`rulePackVersion`、`defaults` 和 `rules`。加载器设置大小上限，拒绝符号链接和非普通文件，使用固定 SHA-256 校验内置包，再逐字段验证类型、枚举、长度、数组上限、规则 ID 唯一性及 P0/P1 安全约束，返回深冻结对象。

- [x] **步骤 4：让目录和默认策略完全使用 JSON**

`edr_rule_catalog.ts` 只保留类型、加载和只读导出；`createDefaultEdrPolicy()` 从规则包读取版本、窗口、阈值、规则默认模式和响应授权，不再内嵌规则条目或默认阈值。

- [x] **步骤 5：运行规则包与验证矩阵**

运行：

```powershell
node scripts/test-edr-rule-catalog.js
node scripts/test-edr-rule-matrix.js
node scripts/test-edr-policy-contract.js
```

预期：全部通过。

### 任务 3：将规则包作为独立安装资源发布

**文件：**
- 修改：`src/electron/electron-builder.yml`
- 创建：`scripts/test-packaged-rule-pack.js`

- [x] **步骤 1：编写打包失败门禁**

断言 `electron-builder.yml` 把 `rules/*.json` 复制到 `resources/rules`，且规则加载器在打包模式只从 `PS_RESOURCES_PATH/rules` 或 `process.resourcesPath/rules` 读取。

- [x] **步骤 2：运行门禁确认失败**

运行：`node scripts/test-packaged-rule-pack.js`

预期：失败并指出安装资源未包含规则包。

- [x] **步骤 3：加入安装资源声明**

在 `extraResources` 中新增 `rules` 目录映射，仅包含 `*.json`；不把可写 ProgramData 目录作为内置规则包来源。

- [x] **步骤 4：执行编译和核心回归**

运行：

```powershell
node scripts/test-edr-ui-mode.js
node scripts/test-edr-rule-catalog.js
node scripts/test-edr-rule-matrix.js
node scripts/test-edr-policy-contract.js
node scripts/test-managed-policy-contract.js
Set-Location src/electron
npx vue-tsc --noEmit
npx vite build
```

预期：全部通过，`dist-electron/main/broker_entry.js` 可在打包资源路径加载 JSON 规则包。
