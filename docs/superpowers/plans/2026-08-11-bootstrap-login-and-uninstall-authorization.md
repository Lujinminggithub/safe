# 初始登录与受控卸载授权实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 `admin/admin123` 首次引导、强制改密与 TOTP 绑定、安装后以交互用户启动客户端、托盘禁止退出，以及在线短码和离线签名令牌双通道的受控卸载。

**Architecture:** PostgreSQL 保存管理员引导状态和在线授权生命周期；管理端用独立 Ed25519 密钥签发卸载票据，客户端 SYSTEM Broker 负责验签、重放保护和维护执行。NSIS 只收集授权输入并调用原生维护入口，升级使用独立签名清单和 `product_repair` 票据，不复用人工卸载授权。

**Tech Stack:** TypeScript、Fastify、PostgreSQL、Vue 3、Pinia、Ed25519、Electron、C++/Win32、NSIS、Windows Service、Task Scheduler。

---

### Task 1: 数据库迁移与初始管理员创建

**Files:**
- Create: `src/management/src/migrations/002_bootstrap_uninstall_authorization.sql`
- Create: `src/management/src/auth/bootstrap_admin.ts`
- Modify: `src/management/src/auth/passwords.ts`
- Modify: `src/management/src/server.ts`
- Create: `src/management/test/bootstrap_admin.test.ts`

- [ ] **Step 1: 写入失败测试**

测试空数据库创建唯一 `admin`，其初始密码可验证为 `admin123`，两个引导标志为真；重复执行不得覆盖已修改账户。

```ts
await ensureBootstrapAdmin(pool)
const user = await pool.query('select * from admin_users where username=$1', ['admin'])
assert.equal(await verifyPassword(user.rows[0].password_hash, 'admin123'), true)
assert.equal(user.rows[0].must_change_password, true)
assert.equal(user.rows[0].must_enroll_totp, true)
await pool.query("update admin_users set password_hash='changed' where username='admin'")
await ensureBootstrapAdmin(pool)
assert.equal((await pool.query("select password_hash from admin_users where username='admin'")).rows[0].password_hash, 'changed')
```

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management test -- bootstrap_admin.test.ts`
Expected: FAIL，提示 `ensureBootstrapAdmin` 或迁移字段不存在。

- [ ] **Step 3: 实现迁移和幂等创建**

迁移增加：

```sql
alter table admin_users add column if not exists must_change_password boolean not null default false;
alter table admin_users add column if not exists must_enroll_totp boolean not null default false;
alter table admin_sessions add column if not exists bootstrap_only boolean not null default false;
alter table devices add column if not exists installation_id text;
```

同时创建 `uninstall_authorizations`、`uninstall_authorization_attempts` 与 `offline_uninstall_nonces` 表；验证码表包含 `code_hash`、`device_id`、`installation_id`、`expires_at`、`used_at`、`failed_attempts`、`locked_until`、`created_by` 和 `reason`。`hashBootstrapPassword()` 只能接受字面量 `admin123`，普通 `hashPassword()` 继续执行至少 14 位的复杂度门禁。`server.ts` 在迁移后调用 `ensureBootstrapAdmin(pool)`。

- [ ] **Step 4: 运行测试**

Run: `pnpm --dir src/management test -- bootstrap_admin.test.ts`
Expected: PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/management/src/migrations/002_bootstrap_uninstall_authorization.sql src/management/src/auth/bootstrap_admin.ts src/management/src/auth/passwords.ts src/management/src/server.ts src/management/test/bootstrap_admin.test.ts
git commit -m "feat(management): add bootstrap administrator state"
```

### Task 2: 引导会话、强制改密与 TOTP 绑定

**Files:**
- Modify: `src/management/src/auth/admin_auth_service.ts`
- Modify: `src/management/src/auth/totp.ts`
- Modify: `src/management/src/routes/admin_auth.ts`
- Modify: `src/management/src/error_handler.ts`
- Create: `src/management/test/admin_bootstrap_auth.test.ts`

- [ ] **Step 1: 写入失败测试**

覆盖首次登录无需 TOTP、引导会话不能读取设备、拒绝把新密码设为 `admin123`、TOTP 必须用有效六位码确认、两步完成后撤销会话以及后续登录必须提供 TOTP。

```ts
const login = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
  payload: { username: 'admin', password: 'admin123' } })
assert.equal(login.statusCode, 200)
assert.equal(login.json().bootstrap.mustChangePassword, true)
assert.equal((await app.inject({ method: 'GET', url: '/api/v1/devices', cookies })).statusCode, 428)
```

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management test -- admin_bootstrap_auth.test.ts`
Expected: FAIL，当前登录强制要求 TOTP 且不存在引导接口。

- [ ] **Step 3: 实现服务端引导状态机**

`AdminSessionView` 和登录响应增加：

```ts
bootstrap: { mustChangePassword: boolean; mustEnrollTotp: boolean }
```

增加接口：

- `POST /api/v1/auth/bootstrap/password`，输入当前密码与新密码；
- `POST /api/v1/auth/bootstrap/totp/start`，返回 TOTP secret 和标准 `otpauth://` URI；
- `POST /api/v1/auth/bootstrap/totp/confirm`，输入六位验证码；
- `GET /api/v1/auth/bootstrap/status`。

`requireReadPermission()` 和 `requireRequestPermission()` 在任一标志为真时抛出 `AUTH_BOOTSTRAP_REQUIRED`。引导接口仍要求有效 session 和 CSRF。两项完成后删除该用户全部 session，要求重新登录。

- [ ] **Step 4: 运行认证测试**

Run: `pnpm --dir src/management test -- admin_bootstrap_auth.test.ts`
Expected: PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/management/src/auth src/management/src/routes/admin_auth.ts src/management/src/error_handler.ts src/management/test/admin_bootstrap_auth.test.ts
git commit -m "feat(management): enforce first login bootstrap"
```

### Task 3: 管理端首次设置向导

**Files:**
- Create: `src/management/web/src/views/BootstrapView.vue`
- Modify: `src/management/web/src/stores/session.ts`
- Modify: `src/management/web/src/router.ts`
- Modify: `src/management/web/src/views/LoginView.vue`
- Modify: `src/management/web/test/session.test.ts`
- Create: `src/management/web/test/bootstrap-routing.test.ts`

- [ ] **Step 1: 写入失败测试**

断言登录表单在引导前不要求 TOTP，登录响应有引导状态时只允许 `/setup`，向导按“修改密码 → 显示 TOTP 密钥/URI → 输入验证码确认”的顺序执行。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management/web test -- session.test.ts bootstrap-routing.test.ts`
Expected: FAIL，缺少 `/setup` 和引导状态。

- [ ] **Step 3: 实现向导页面和路由门禁**

`session.ts` 保存 `bootstrap`，暴露 `bootstrapPending`。路由规则为：未登录跳转 `/login`；已登录且引导未完成时任何页面跳转 `/setup`；普通会话访问 `/setup` 跳转 `/`。登录页仅在普通后续登录时显示动态验证码，首次凭据提交允许空 TOTP。向导完成后清空本地 session 并回到登录页。

- [ ] **Step 4: 运行 Web 测试和类型检查**

Run: `pnpm --dir src/management/web test -- session.test.ts bootstrap-routing.test.ts`
Run: `pnpm --dir src/management/web typecheck`
Expected: 全部 PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/management/web/src src/management/web/test
git commit -m "feat(console): add mandatory administrator setup"
```

### Task 4: 在线八位卸载验证码

**Files:**
- Create: `src/management/src/uninstall/uninstall_authorization_service.ts`
- Create: `src/management/src/uninstall/uninstall_ticket_signer.ts`
- Create: `src/management/src/routes/admin_uninstall.ts`
- Create: `src/management/src/routes/agent_uninstall.ts`
- Modify: `src/management/src/app.ts`
- Modify: `src/management/src/server.ts`
- Modify: `src/management/src/auth/authorization.ts`
- Create: `src/management/test/uninstall_authorization.test.ts`

- [ ] **Step 1: 写入失败测试**

覆盖八位数字格式、只存 SHA-256/HMAC 指纹、十分钟过期、设备与安装实例绑定、事务单次消费、错误五次锁定十五分钟，以及并发兑换只能成功一次。

```ts
const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'retire', actorId: 'admin' })
assert.match(issued.code, /^\d{8}$/u)
assert.equal((await Promise.allSettled([redeem(), redeem()])).filter(x => x.status === 'fulfilled').length, 1)
```

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management test -- uninstall_authorization.test.ts`
Expected: FAIL，卸载授权服务不存在。

- [ ] **Step 3: 实现签发、兑换和审计**

管理接口 `POST /api/v1/devices/:deviceId/uninstall-authorizations` 仅允许 `system_admin`，返回一次明文验证码。设备接口 `POST /api/v1/agent/uninstall-authorizations/redeem` 通过 mTLS 解析设备 ID，输入 `installationId` 和 `code`，成功返回 Ed25519 签名票据：

```ts
interface UninstallTicket {
  version: 1; authorizationId: string; tenantId: string; deviceId: string; installationId: string
  scope: 'product_uninstall'; issuedAt: string; expiresAt: string; nonce: string
  signature: { algorithm: 'ed25519'; keyId: string; value: string }
}
```

审计记录签发、失败、锁定、兑换和使用，不记录明文验证码。

- [ ] **Step 4: 运行测试**

Run: `pnpm --dir src/management test -- uninstall_authorization.test.ts`
Expected: PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/management/src/uninstall src/management/src/routes src/management/src/app.ts src/management/src/server.ts src/management/src/auth/authorization.ts src/management/test/uninstall_authorization.test.ts
git commit -m "feat(management): issue one-time uninstall codes"
```

### Task 5: 管理端卸载授权页面与离线恢复工具

**Files:**
- Create: `src/management/web/src/views/UninstallAuthorizationView.vue`
- Modify: `src/management/web/src/router.ts`
- Modify: `src/management/web/src/views/DeviceDetailView.vue`
- Create: `src/management/src/uninstall/offline_recovery.ts`
- Create: `src/management/src/cli/create_offline_uninstall_token.ts`
- Create: `src/management/test/offline_recovery.test.ts`
- Create: `src/management/web/test/uninstall-authorization-view.test.ts`

- [ ] **Step 1: 写入失败测试**

验证页面必须选择设备并填写原因，短码只显示一次；离线 CLI 生成的令牌包含设备、安装实例、用途、过期时间与随机数，公钥验签成功，篡改任一字段失败。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management test -- offline_recovery.test.ts`
Run: `pnpm --dir src/management/web test -- uninstall-authorization-view.test.ts`
Expected: FAIL，页面和签名工具不存在。

- [ ] **Step 3: 实现 UI 和离线 CLI**

设备详情增加“生成卸载授权”入口。在线模式显示八位码、剩余时间和使用状态；离线模式导出 `.psua` 文件。CLI 从超级管理员离线保管的加密 Ed25519 私钥读取密钥，要求从终端安全输入口令，禁止命令行参数或日志携带私钥与口令。

- [ ] **Step 4: 运行测试和 Web 构建**

Run: `pnpm --dir src/management test -- offline_recovery.test.ts`
Run: `pnpm --dir src/management/web test -- uninstall-authorization-view.test.ts`
Run: `pnpm --dir src/management/web build`
Expected: 全部 PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/management/src/uninstall src/management/src/cli src/management/web/src src/management/test/offline_recovery.test.ts src/management/web/test/uninstall-authorization-view.test.ts
git commit -m "feat(console): manage online and offline uninstall authorization"
```

### Task 6: 客户端卸载票据验签与重放保护

**Files:**
- Create: `src/electron/main/modules/uninstall_authorization.ts`
- Create: `src/electron/main/modules/uninstall_replay_store.ts`
- Modify: `src/electron/main/modules/management_http.ts`
- Modify: `src/electron/main/modules/management_agent_runtime.ts`
- Modify: `src/electron/main/modules/system_broker.ts`
- Modify: `src/electron/main/modules/broker_protocol.ts`
- Modify: `src/electron/main/modules/broker_authorization.ts`
- Create: `scripts/test-uninstall-authorization.js`
- Create: `scripts/test-uninstall-replay-store.js`

- [ ] **Step 1: 写入失败测试**

覆盖在线票据和离线令牌的签名、设备、安装实例、scope、时间窗和 nonce 校验；同一 nonce 第二次使用必须失败；持久化主文件损坏时从备份恢复。

- [ ] **Step 2: 运行测试并确认失败**

Run: `node scripts/test-uninstall-authorization.js`
Run: `node scripts/test-uninstall-replay-store.js`
Expected: FAIL，验签器和重放存储不存在。

- [ ] **Step 3: 实现 SYSTEM Broker 授权接口**

增加 Broker 方法：

- `maintenance.uninstall.redeem`：向管理端兑换短码；
- `maintenance.uninstall.verifyOffline`：本地验签离线令牌；
- `maintenance.uninstall.consume`：原子消费 nonce 并生成仅内存维护句柄。

上述方法只允许受信维护主机角色，UI 和普通原始管道客户端不得调用。重放存储位于 `%ProgramData%\PersonalSafer\maintenance\used-authorizations.json`，双副本原子写入，SYSTEM 与 Administrators ACL，保留 90 天且最多 10,000 条。

- [ ] **Step 4: 运行测试、Broker 协议和 TypeScript 检查**

Run: `node scripts/test-uninstall-authorization.js`
Run: `node scripts/test-uninstall-replay-store.js`
Run: `node scripts/test-broker-protocol.js`
Run: `node scripts/test-broker-authorization.js`
Run: `pnpm --dir src/electron typecheck`
Expected: 全部 PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/electron/main/modules scripts/test-uninstall-authorization.js scripts/test-uninstall-replay-store.js scripts/test-broker-protocol.js scripts/test-broker-authorization.js
git commit -m "feat(agent): verify uninstall authorization tickets"
```

### Task 7: 原生维护入口与 NSIS 卸载门禁

**Files:**
- Create: `src/native/src/broker/uninstall_authorization.cpp`
- Create: `src/native/src/broker/uninstall_authorization.h`
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `src/native/binding.gyp`
- Modify: `src/electron/build/installer.nsh`
- Create: `scripts/test-uninstall-installer-gate.js`
- Modify: `scripts/test-native-maintenance-unload.js`

- [ ] **Step 1: 写入失败测试**

静态和原生单元测试断言：未验证时不允许进入 `RunMaintenanceStopAsSystem`；在线与离线输入写入受 ACL 保护的临时文件；失败发生在停止客户端和解锁驱动之前；普通 `/S` 静默参数不能跳过授权。

- [ ] **Step 2: 运行测试并确认失败**

Run: `node scripts/test-uninstall-installer-gate.js`
Expected: FAIL，卸载器没有授权页面和原生门禁。

- [ ] **Step 3: 实现授权页面和维护句柄**

使用 `nsDialogs.nsh` 增加卸载自定义页面，提供在线八位验证码输入、离线长令牌粘贴和 `.psua` 文件选择。输入保存到 `$PLUGINSDIR` 临时文件并收紧 ACL，调用：

```text
PersonalSaferBroker.exe --authorize-uninstall --mode=<online|offline> --input-file=<path> --install-dir=<path>
```

原生入口通过受保护 Broker 管道取得一次性维护句柄，句柄校验成功后才调用现有维护停止链。卸载完成或失败后删除临时输入和句柄；日志仅记录授权 ID 与错误码。

- [ ] **Step 4: 编译原生组件并运行测试**

Run: `node scripts/test-uninstall-installer-gate.js`
Run: `node scripts/test-native-maintenance-unload.js`
Run: `pnpm --dir src/electron rebuild`
Expected: 全部 PASS，`PersonalSaferBroker.exe` 构建成功。

- [ ] **Step 5: 提交本任务**

```bash
git add src/native/src/broker src/native/binding.gyp src/electron/build/installer.nsh scripts/test-uninstall-installer-gate.js scripts/test-native-maintenance-unload.js
git commit -m "feat(installer): require authorized uninstall maintenance"
```

### Task 8: 受信升级票据与安装完成启动

**Files:**
- Create: `src/electron/scripts/generate-upgrade-manifest.js`
- Modify: `src/electron/package.json`
- Modify: `src/electron/electron-builder.yml`
- Modify: `src/electron/build/installer.nsh`
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `src/native/src/broker/client_autostart.cpp`
- Modify: `src/native/src/broker/client_autostart.h`
- Modify: `src/native/src/native_entry.cpp`
- Modify: `src/electron/main/index.ts`
- Create: `scripts/test-trusted-upgrade-ticket.js`
- Modify: `scripts/test-client-autostart.js`

- [ ] **Step 1: 写入失败测试**

覆盖升级清单哈希/签名/版本/安装实例校验，伪造和过期清单失败；首次安装完成调用“在活动会话启动”，重复调用不产生第二个客户端，启动进程不继承安装器的提升令牌。

- [ ] **Step 2: 运行测试并确认失败**

Run: `node scripts/test-trusted-upgrade-ticket.js`
Run: `node scripts/test-client-autostart.js`
Expected: FAIL，缺少签名清单和交互会话启动入口。

- [ ] **Step 3: 实现升级清单和交互用户启动**

构建前生成包含版本、安装包内容哈希、签发时间和 key ID 的规范 JSON 与 Ed25519 签名。安装器在停止旧版本前调用原生 `--authorize-upgrade`，取得 `product_repair` 票据；旧卸载器只在票据绑定当前安装器进程和清单哈希时静默执行。

原生 `LaunchClientInActiveSession()` 使用活动控制台 session token、`CreateEnvironmentBlock` 和 `CreateProcessAsUserW` 启动普通用户客户端，并先检测现有同 session 实例。`customInstall` 在 Broker 服务和计划任务注册成功后调用该入口。

- [ ] **Step 4: 运行测试和构建前检查**

Run: `node scripts/test-trusted-upgrade-ticket.js`
Run: `node scripts/test-client-autostart.js`
Run: `pnpm --dir src/electron typecheck`
Expected: 全部 PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/electron/scripts src/electron/package.json src/electron/electron-builder.yml src/electron/build/installer.nsh src/native/src/broker src/native/src/native_entry.cpp src/electron/main/index.ts scripts/test-trusted-upgrade-ticket.js scripts/test-client-autostart.js
git commit -m "feat(installer): authorize upgrades and launch client after install"
```

### Task 9: 托盘禁止退出与生命周期回归

**Files:**
- Modify: `src/electron/main/tray.ts`
- Modify: `src/electron/main/modules/product_window_lifecycle.ts`
- Modify: `scripts/test-tray-window-binding.js`
- Modify: `scripts/test-product-window-lifecycle.js`

- [ ] **Step 1: 写入失败测试**

断言托盘模板不含“退出”或调用 `app.quit()` 的菜单项，窗口关闭只隐藏；系统关机、注销和受信维护仍可设置内部 quitting 状态并退出。

- [ ] **Step 2: 运行测试并确认失败**

Run: `node scripts/test-tray-window-binding.js`
Run: `node scripts/test-product-window-lifecycle.js`
Expected: FAIL，当前托盘仍包含退出菜单。

- [ ] **Step 3: 删除用户退出入口并保留内部生命周期**

托盘只建立“打开主窗口、系统信息、关于”三项。`quitApp()` 保持为未暴露给 renderer 的内部维护接口；`before-quit`、`session-end` 与维护流程明确设置 `_isQuitting`，普通关闭继续隐藏窗口。

- [ ] **Step 4: 运行生命周期测试**

Run: `node scripts/test-tray-window-binding.js`
Run: `node scripts/test-product-window-lifecycle.js`
Expected: PASS。

- [ ] **Step 5: 提交本任务**

```bash
git add src/electron/main/tray.ts src/electron/main/modules/product_window_lifecycle.ts scripts/test-tray-window-binding.js scripts/test-product-window-lifecycle.js
git commit -m "feat(client): remove user exit controls"
```

### Task 10: 全量验证、部署更新与安装包

**Files:**
- Modify: `src/management/README.md`
- Modify: `docs/superpowers/specs/2026-08-11-bootstrap-login-and-uninstall-authorization-design.md`（仅在实现存在偏差时同步）
- Create: `scripts/test-bootstrap-uninstall-boundaries.js`

- [ ] **Step 1: 增加跨模块边界门禁**

断言管理端引导会话不能签发卸载码、在线短码不进入日志、离线私钥不在客户端包、NSIS 静默卸载不能绕过、升级票据 scope 与卸载 scope 严格分离。

- [ ] **Step 2: 运行管理端完整门禁**

Run: `pnpm --dir src/management test`
Run: `pnpm --dir src/management typecheck`
Run: `pnpm --dir src/management build`
Expected: 全部 PASS。

- [ ] **Step 3: 运行客户端完整门禁**

Run: `node scripts/test-bootstrap-uninstall-boundaries.js`
Run: `node scripts/test-uninstall-authorization.js`
Run: `node scripts/test-uninstall-replay-store.js`
Run: `node scripts/test-uninstall-installer-gate.js`
Run: `node scripts/test-trusted-upgrade-ticket.js`
Run: `node scripts/test-client-autostart.js`
Run: `node scripts/test-tray-window-binding.js`
Run: `node scripts/test-product-window-lifecycle.js`
Run: `pnpm --dir src/electron typecheck`
Expected: 全部 PASS。

- [ ] **Step 4: 构建并验证 Windows 安装包**

Run: `pnpm --dir src/electron build`
Expected: NSIS 构建成功且 `verify-packaged-driver.js` 通过。记录 `PersonalSafer Setup 1.0.0.1.exe` 的 SHA-256。

- [ ] **Step 5: 更新已部署管理端**

部署迁移和新 Web/服务版本后，使用 root-only 一次性重置命令将当前 `admin` 设为 `admin123` 并置两个引导标志；该命令完成即删除，不在服务启动时重复执行。验证 `/readyz`、首次登录、改密/TOTP 门禁和设备卸载授权签发。

- [ ] **Step 6: VM 验收矩阵**

验证首次安装自动启动、托盘无退出、关闭窗口隐藏、在线授权卸载、验证码过期/重放、断网离线恢复、未经授权卸载失败、受信升级成功、伪造升级失败、卸载中断恢复和重启后自启动。

- [ ] **Step 7: 提交验证与文档**

```bash
git add src/management/README.md scripts/test-bootstrap-uninstall-boundaries.js docs/superpowers/specs/2026-08-11-bootstrap-login-and-uninstall-authorization-design.md
git commit -m "test: verify bootstrap and uninstall authorization boundaries"
```

## 自检结果

- 规格覆盖：首次登录、强制改密、TOTP、服务端权限门禁、在线短码、离线令牌、重放保护、托盘、安装后启动、受信升级、审计和验证矩阵均有对应任务。
- 占位符扫描：所有步骤均给出具体文件、接口、命令和预期结果。
- 类型一致性：统一使用 `installationId`、`product_uninstall`、`product_repair`、`UninstallTicket` 和 `bootstrap` 状态。
- 安全顺序：所有卸载授权失败均发生在停止进程、解除自保和卸载驱动之前。
