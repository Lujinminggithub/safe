# 管理员密码提示实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让首次改密页面准确展示密码规则，并针对长度不足和复用初始密码给出明确反馈。

**Architecture:** 保持后端密码策略不变，仅在 Vue 引导页面呈现规则并按稳定错误码映射中文文案。组件测试通过真实 API 错误响应验证用户可见行为。

**Tech Stack:** Vue 3、Pinia、Vitest、Vue Test Utils。

---

### Task 1: 明确密码规则与错误提示

**Files:**
- Modify: `src/management/web/src/views/BootstrapView.vue`
- Test: `src/management/web/test/bootstrap-routing.test.ts`

- [ ] **Step 1: 写失败测试**

断言页面常驻显示“至少 14 个字符，且不能与初始密码 admin123 相同”，并断言 `PASSWORD_LENGTH_INVALID` 与 `AUTH_BOOTSTRAP_PASSWORD_REUSE_INVALID` 分别显示准确提示。

- [ ] **Step 2: 运行测试确认 RED**

Run: `pnpm --dir src/management test:web`

Expected: 新增断言因旧泛化提示失败。

- [ ] **Step 3: 最小实现**

在新密码输入框下增加常驻规则文案，并在 `messageFor` 中按两个稳定错误码返回具体中文提示。

- [ ] **Step 4: 完整验证**

Run: `pnpm --dir src/management test:web && pnpm --dir src/management typecheck && pnpm --dir src/management build:web`

Expected: 全部通过。

- [ ] **Step 5: 部署与远端校验**

将预编译 `dist/web` 同步到当前 systemd release，重启服务并验证 `/readyz` 与实际登录资源包含新提示。
