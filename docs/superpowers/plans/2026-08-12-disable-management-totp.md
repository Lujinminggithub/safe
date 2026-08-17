# 管理端取消动态验证码实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 所有管理账号改为仅用户名和密码登录，首次默认管理员仅强制修改密码，不再绑定或校验 TOTP。

**Architecture:** 保留旧数据库字段以兼容既有安装，但通过迁移清空所有 TOTP 密钥并关闭 `must_enroll_totp`。认证服务不再接受或校验动态验证码；bootstrap 门禁只由 `must_change_password` 控制。Web 删除动态验证码输入和绑定步骤，旧 TOTP API 明确返回已停用。

**Tech Stack:** TypeScript、Fastify、PostgreSQL migration、Vue 3、Pinia、Node test、Vue Test Utils。

---

### Task 1: 后端密码登录与数据迁移

**Files:**
- Create: `src/management/src/migrations/004_disable_admin_totp.sql`
- Modify: `src/management/src/auth/bootstrap_admin.ts`
- Modify: `src/management/src/auth/admin_auth_service.ts`
- Modify: `src/management/src/routes/admin_auth.ts`
- Modify: `src/management/src/error_handler.ts`
- Test: `src/management/test/bootstrap_admin.test.ts`
- Test: `src/management/test/admin_auth_routes.test.mjs`

- [ ] **Step 1: 写失败测试**

覆盖默认管理员创建时 `must_enroll_totp=false`、普通账号无 TOTP 登录成功、提供错误 TOTP 也不影响密码认证、bootstrap 改密后撤销旧会话、TOTP start/confirm 返回 `410 AUTH_TOTP_DISABLED`，以及迁移清空旧密钥和标志。

- [ ] **Step 2: 运行聚焦测试并确认 RED**

Run: `pnpm --dir src/management exec node --test test/bootstrap_admin.test.ts test/admin_auth_routes.test.mjs`

Expected: 断言因当前仍要求 TOTP 而失败。

- [ ] **Step 3: 最小实现密码认证语义**

新增迁移：

```sql
update admin_users
set totp_secret_ciphertext = null, must_enroll_totp = false, updated_at = now()
where totp_secret_ciphertext is not null or must_enroll_totp = true;
```

创建默认管理员时写入 `must_enroll_totp=false`；登录只校验用户名、密码、状态与锁定；bootstrap 只由 `must_change_password` 决定；TOTP 路由稳定返回 410。

- [ ] **Step 4: 运行聚焦和管理端全量测试**

Run: `pnpm --dir src/management test && pnpm --dir src/management typecheck`

Expected: 全部通过，仅真实 PostgreSQL 环境门禁可因缺少 `PS_TEST_DATABASE_URL` 跳过。

### Task 2: Web 登录与首次改密界面

**Files:**
- Modify: `src/management/web/src/views/LoginView.vue`
- Modify: `src/management/web/src/views/BootstrapView.vue`
- Modify: `src/management/web/src/stores/session.ts`
- Modify: `src/management/web/src/router.ts`
- Test: `src/management/web/test/session.test.ts`
- Test: `src/management/web/test/bootstrap-routing.test.ts`

- [ ] **Step 1: 写失败测试**

覆盖登录请求只发送 username/password、页面不存在 TOTP 输入、首次向导只有改密一步、改密完成后清 session 并返回登录页、路由不再因 `mustEnrollTotp` 进入 setup。

- [ ] **Step 2: 运行 Web 测试确认 RED**

Run: `pnpm --dir src/management test:web`

Expected: 现有 TOTP 控件和两步向导导致断言失败。

- [ ] **Step 3: 最小实现单步改密流程**

删除登录页动态验证码字段；session store 的 login 类型只保留 username/password；BootstrapView 仅显示密码修改表单，成功后清理本地 session 并导航 `/login?setup=complete`；路由 bootstrapPending 只看 `mustChangePassword`。

- [ ] **Step 4: 运行 Web 全量验证**

Run: `pnpm --dir src/management test:web && pnpm --dir src/management typecheck && pnpm --dir src/management build:web`

Expected: 全部通过。

### Task 3: 文档和最终复验

**Files:**
- Modify: `src/management/README.md`

- [ ] **Step 1: 更新中文部署说明**

将首次登录说明改为 `admin/admin123` 后强制修改密码，删除 Authenticator/TOTP 操作说明。

- [ ] **Step 2: 运行最终门禁**

Run: `pnpm --dir src/management test && pnpm --dir src/management typecheck && pnpm --dir src/management build && git diff --check`

Expected: 测试、类型检查、构建和差异检查全部通过。
