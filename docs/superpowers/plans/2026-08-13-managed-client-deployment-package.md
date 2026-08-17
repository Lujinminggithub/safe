# 受管理客户端部署包实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 管理端校验并保存不可变的 PersonalSafer `EXE + .psup` 发布版本，按需生成只允许一台设备在 24 小时内注册一次的 ZIP 部署包，并让客户端安全消费其中的注册文件。

**Architecture:** 管理端新增独立的发布仓库、Authenticode/sidecar 校验器和流式 ZIP 服务；发布文件以内容寻址方式保存，注册令牌仅以租户域分离 HMAC 入库。安装器把旁置注册文件复制到 ProgramData 的 SYSTEM 暂存区，Broker 注册成功或确认令牌终态后删除；已注册设备只接受签名策略中的管理地址迁移，不接受旁置文件改写身份。

**Tech Stack:** Node.js 22、TypeScript、Fastify 5、PostgreSQL、`@fastify/multipart`、`archiver`、`osslsigncode`、Vue 3、Pinia、Vitest、Electron、NSIS、Node test runner。

---

## 文件结构

新增或修改文件按职责拆分如下：

- `src/management/src/migrations/005_client_releases.sql`：发布版本、令牌发布绑定与撤销状态。
- `src/management/src/enrollment/enrollment_token_key.ts`：从 master key 和 tenantId 派生注册令牌 HMAC 密钥。
- `src/management/src/client_release/client_release_types.ts`：发布记录、sidecar 和上传 DTO。
- `src/management/src/client_release/authenticode_verifier.ts`：Linux 生产环境的 Authenticode 验证适配器。
- `src/management/src/client_release/sidecar_verifier.ts`：精确解析、规范化和 Ed25519 验证 `.psup`。
- `src/management/src/client_release/client_release_store.ts`：临时文件、内容寻址发布文件和清理边界。
- `src/management/src/client_release/client_release_service.ts`：不可变发布生命周期与数据库事务。
- `src/management/src/client_release/deployment_package_service.ts`：创建单次令牌并流式生成 ZIP。
- `src/management/src/routes/admin_client_releases.ts`：上传、发布、停用、生成 ZIP 和撤销接口。
- `src/management/web/src/views/ClientReleasesView.vue`：发布文件与部署包页面。
- `src/management/web/src/stores/client_releases.ts`：发布列表、上传和下载状态。
- `src/electron/main/modules/agent_enrollment.ts`：注册终态分类和受保护引导文件生命周期。
- `src/electron/main/modules/management_agent_runtime.ts`：已注册设备忽略引导文件以及管理地址迁移。
- `src/electron/build/installer.nsh`：把旁置注册文件复制到 ProgramData，而不是管理员用户 AppData。
- `scripts/test-managed-deployment-package.js`：跨管理端、安装器与客户端的静态交付契约。

## Task 1：数据库与注册令牌密钥边界

**Files:**
- Create: `src/management/src/migrations/005_client_releases.sql`
- Create: `src/management/src/enrollment/enrollment_token_key.ts`
- Modify: `src/management/src/pki/enrollment.ts`
- Modify: `src/management/src/server.ts`
- Test: `src/management/test/client_release_schema.test.ts`
- Test: `src/management/test/enrollment.test.mjs`

- [ ] **Step 1: 写失败的迁移和 HMAC 测试**

新增测试，断言迁移后存在 `client_releases`，`enrollment_tokens` 具有 `client_release_id`、`revoked_at`，并且令牌表只保存 64 位十六进制 HMAC。测试还要证明同一明文令牌在不同 tenantId 下产生不同结果：

```ts
const first = deriveEnrollmentTokenHmacKey(masterKey, 'tenant-a')
const second = deriveEnrollmentTokenHmacKey(masterKey, 'tenant-b')
assert.notDeepEqual(first, second)
assert.match(enrollmentTokenFingerprint(first, token), /^[a-f0-9]{64}$/u)
```

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management exec node --test test/client_release_schema.test.ts test/enrollment.test.mjs`

Expected: FAIL，提示缺少 `005_client_releases.sql` 或 `deriveEnrollmentTokenHmacKey`。

- [ ] **Step 3: 编写迁移**

迁移创建不可变发布表并扩展令牌表：

```sql
create table client_releases (
  id text primary key,
  tenant_id text not null,
  version text not null,
  executable_name text not null,
  executable_sha256 text not null check (executable_sha256 ~ '^[a-f0-9]{64}$'),
  executable_size bigint not null check (executable_size > 0),
  executable_object_key text not null,
  sidecar_name text not null,
  sidecar_sha256 text not null check (sidecar_sha256 ~ '^[a-f0-9]{64}$'),
  sidecar_size bigint not null check (sidecar_size > 0),
  sidecar_object_key text not null,
  signer_fingerprint_sha256 text not null check (signer_fingerprint_sha256 ~ '^[a-f0-9]{64}$'),
  sidecar_metadata jsonb not null,
  status text not null check (status in ('draft', 'published', 'disabled')),
  created_by text references admin_users(id),
  created_at timestamptz not null default now(),
  published_at timestamptz,
  disabled_at timestamptz,
  unique(tenant_id, version),
  unique(tenant_id, executable_sha256, sidecar_sha256)
);
alter table enrollment_tokens add column client_release_id text references client_releases(id);
alter table enrollment_tokens add column revoked_at timestamptz;
```

- [ ] **Step 4: 实现域分离 HMAC 并替换普通 SHA-256**

`deriveEnrollmentTokenHmacKey()` 使用 HKDF-SHA256，`info` 固定为 `PersonalSafer/enrollment-token/v1/<tenantId>`；`EnrollmentService` 构造函数必须接收该密钥，创建和消费统一调用 `createHmac('sha256', key)`。不得把 master key 或 HMAC key 写日志、审计或数据库。

- [ ] **Step 5: 验证迁移与注册并发语义**

Run: `pnpm --dir src/management exec node --test test/client_release_schema.test.ts test/enrollment.test.mjs`

Expected: PASS，且原有“一次令牌并发注册只有一个成功”仍通过。

- [ ] **Step 6: 提交本任务**

```powershell
git add src/management/src/migrations/005_client_releases.sql src/management/src/enrollment src/management/src/pki/enrollment.ts src/management/src/server.ts src/management/test/client_release_schema.test.ts src/management/test/enrollment.test.mjs
git commit -m "feat(management): bind enrollment tokens to tenant releases"
```

## Task 2：发布文件严格校验与不可变存储

**Files:**
- Create: `src/management/src/client_release/client_release_types.ts`
- Create: `src/management/src/client_release/authenticode_verifier.ts`
- Create: `src/management/src/client_release/sidecar_verifier.ts`
- Create: `src/management/src/client_release/client_release_store.ts`
- Create: `src/management/src/client_release/client_release_service.ts`
- Modify: `src/management/src/config.ts`
- Test: `src/management/test/client_release_validation.test.ts`

- [ ] **Step 1: 写发布校验失败测试**

覆盖缺文件、基础名称不同、路径穿越、EXE 哈希错配、sidecar 非规范 JSON、未知 keyId、Ed25519 签名错误、Authenticode 非有效、签名证书指纹不符、重复版本和原地覆盖。测试使用假的 `AuthenticodeVerifier`，不依赖测试机是否安装 `osslsigncode`。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management exec node --test test/client_release_validation.test.ts`

Expected: FAIL with `ERR_MODULE_NOT_FOUND` for `client_release_service.ts`。

- [ ] **Step 3: 实现精确 sidecar 校验器**

复用客户端 `UpgradeSidecar` 的八个精确字段和规范 JSON 编码规则。校验器必须接收可信 `product_upgrade` 公钥集合，验证 `installerSha256`、版本、有效期、`keyId` 和 Ed25519 签名；未知字段、重复 JSON key、非规范序列化全部拒绝。

- [ ] **Step 4: 实现 Authenticode 生产适配器**

`OsslsigncodeVerifier` 使用 `spawn()` 参数数组执行：

```text
osslsigncode verify -in <temporary-exe>
```

环境固定 `LC_ALL=C`，设置 60 秒超时和 1 MiB 输出上限。只接受退出码 `0`、单一 signer，并从限定行解析 64 位 `Certificate SHA256 digest`；与 `PS_CLIENT_RELEASE_SIGNER_SHA256` 常量时间比较。命令路径来自 `PS_OSSLSIGNCODE_PATH`，不经过 shell。

- [ ] **Step 5: 实现内容寻址存储**

`ClientReleaseStore` 只接受服务生成的 UUID 临时名；发布对象键为 `sha256/<前两位>/<完整哈希>`。写入流程为同文件系统临时写入、`fsync`、哈希复核、原子重命名。已存在同哈希对象只读复用；任何调用方都不能传绝对目标路径。

- [ ] **Step 6: 实现不可变发布服务**

`ClientReleaseService.createDraft()` 先完成两文件校验和存储，再在事务中插入 draft。`publish()` 只允许 draft -> published；`disable()` 只允许 published -> disabled；不存在反向状态或更新文件路径的方法。

- [ ] **Step 7: 验证校验和存储边界**

Run: `pnpm --dir src/management exec node --test test/client_release_validation.test.ts`

Expected: PASS，并证明所有失败路径均未创建可发布数据库记录。

- [ ] **Step 8: 提交本任务**

```powershell
git add src/management/src/client_release src/management/src/config.ts src/management/test/client_release_validation.test.ts
git commit -m "feat(management): validate immutable client releases"
```

## Task 3：发布上传、列表和状态 API

**Files:**
- Modify: `src/management/package.json`
- Modify: `src/management/pnpm-lock.yaml`
- Modify: `src/management/src/auth/authorization.ts`
- Create: `src/management/src/routes/admin_client_releases.ts`
- Modify: `src/management/src/app.ts`
- Modify: `src/management/src/server.ts`
- Modify: `src/management/src/error_handler.ts`
- Test: `src/management/test/admin_client_releases.test.ts`

- [ ] **Step 1: 写 multipart API 失败测试**

测试系统管理员上传两个命名字段 `installer` 和 `sidecar`；缺字段、多余字段、超过大小、非 system_admin、无 CSRF、上传中断均拒绝。测试列表返回元数据但不返回对象存储路径。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management exec node --test test/admin_client_releases.test.ts`

Expected: FAIL，路由返回 404。

- [ ] **Step 3: 增加依赖和独立权限**

安装 `@fastify/multipart`，新增权限：

```ts
| 'client_release.read'
| 'client_release.write'
| 'client_release.publish'
| 'deployment_package.create'
```

仅 `system_admin` 获得后三项；`policy_admin` 和 `auditor` 不获得发布或下载权限。

- [ ] **Step 4: 实现上传和生命周期路由**

注册：

```text
POST /api/v1/client-releases
GET  /api/v1/client-releases
POST /api/v1/client-releases/:id/publish
POST /api/v1/client-releases/:id/disable
```

上传用 `request.parts()` 逐流写入服务生成的临时路径，限制两个文件、单文件 1 GiB、总请求 1100 MiB、字段名和文件名长度。路由 finally 删除尚未移交给 store 的临时文件。

- [ ] **Step 5: 增加审计和稳定错误码**

上传、发布、停用分别写 `client_release.upload`、`client_release.publish`、`client_release.disable`；details 只含版本、大小、哈希和结果，不含内部路径。映射签名、哈希、状态冲突和上传上限错误为稳定 400/409/413。

- [ ] **Step 6: 验证路由**

Run: `pnpm --dir src/management exec node --test test/admin_client_releases.test.ts`

Expected: PASS。

- [ ] **Step 7: 提交本任务**

```powershell
git add src/management/package.json src/management/pnpm-lock.yaml src/management/src/auth/authorization.ts src/management/src/routes/admin_client_releases.ts src/management/src/app.ts src/management/src/server.ts src/management/src/error_handler.ts src/management/test/admin_client_releases.test.ts
git commit -m "feat(management): add client release administration APIs"
```

## Task 4：动态 ZIP、撤销和旧裸 JSON 入口退役

**Files:**
- Modify: `src/management/package.json`
- Modify: `src/management/pnpm-lock.yaml`
- Create: `src/management/src/client_release/deployment_package_service.ts`
- Modify: `src/management/src/routes/admin_client_releases.ts`
- Modify: `src/management/src/routes/admin_enrollment.ts`
- Modify: `src/management/src/pki/enrollment.ts`
- Test: `src/management/test/deployment_package.test.ts`

- [ ] **Step 1: 写 ZIP 和令牌生命周期失败测试**

使用小型 fixture EXE/sidecar，断言 ZIP 根目录精确包含三个文件、注册 JSON 引用当前发布版本的管理配置、令牌 24 小时有效且 maxUses=1。覆盖下载中断后令牌仍存在、撤销后无法注册、disabled 发布不能生成、新旧裸 JSON 路由返回 410。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management exec node --test test/deployment_package.test.ts`

Expected: FAIL，部署包路由 404。

- [ ] **Step 3: 实现有界临时 ZIP 服务**

增加 `archiver` 和类型包，使用 ZIP store 模式避免重复压缩 200+ MiB 安装程序。顺序把 EXE 文件流、sidecar 文件流和内存中小于 64 KiB 的注册 JSON 写入服务生成的唯一临时 ZIP；完成后 `fsync`、`stat` 并复核 1100 MiB 输出上限，再以文件流响应。临时文件路径不暴露给路由调用方，archive error、请求取消和响应 close 后统一删除。

- [ ] **Step 4: 原子创建绑定发布的令牌**

`createDeployment()` 在事务中锁定 published 记录，创建 `expiresAt=now+24h`、`max_uses=1`、`client_release_id=<id>` 的令牌。响应开始前提交事务；客户端断开时不删除令牌，只写下载失败审计，管理员随后撤销。

- [ ] **Step 5: 实现部署包和撤销路由**

```text
POST /api/v1/client-releases/:id/deployment-packages
POST /api/v1/enrollment-tokens/:id/revoke
```

响应头包含 `Cache-Control: no-store`、`Pragma: no-cache`、准确 `Content-Length`、RFC 5987 安全附件名和 `X-Content-Type-Options: nosniff`。撤销只允许未使用且未过期令牌，并写审计。

- [ ] **Step 6: 退役裸注册 JSON API**

保留 `/api/v1/enrollment-tokens` 路由以兼容旧前端，但固定返回 HTTP 410 `{ error: 'ENROLLMENT_FILE_DOWNLOAD_RETIRED' }`；Agent 的 `/api/v1/agent/enroll` 不变。

- [ ] **Step 7: 验证 ZIP 内容与并发注册**

Run: `pnpm --dir src/management exec node --test test/deployment_package.test.ts test/enrollment.test.mjs`

Expected: PASS。

- [ ] **Step 8: 提交本任务**

```powershell
git add src/management/package.json src/management/pnpm-lock.yaml src/management/src/client_release/deployment_package_service.ts src/management/src/routes/admin_client_releases.ts src/management/src/routes/admin_enrollment.ts src/management/src/pki/enrollment.ts src/management/test/deployment_package.test.ts
git commit -m "feat(management): stream single-device deployment packages"
```

## Task 5：客户端注册文件安全消费

**Files:**
- Modify: `src/electron/build/installer.nsh`
- Modify: `src/electron/main/modules/agent_enrollment.ts`
- Modify: `src/electron/main/modules/management_agent_runtime.ts`
- Modify: `scripts/test-agent-enrollment.js`
- Modify: `scripts/test-management-agent-runtime.js`
- Create: `scripts/test-managed-deployment-package.js`

- [ ] **Step 1: 写客户端生命周期失败测试**

静态合同要求安装器从 `$EXEDIR\PersonalSafer-enrollment.json` 读取，但目标必须是 `$COMMONAPPDATA\PersonalSafer\agent\enrollment-bootstrap.json`；不得写 `$APPDATA`。运行时测试覆盖注册成功删除、401/410 终态删除、网络超时保留重试、已有 registration 时忽略并删除预期暂存文件、不会读取任意命令行路径。

- [ ] **Step 2: 运行测试并确认失败**

Run: `node scripts/test-agent-enrollment.js && node scripts/test-management-agent-runtime.js && node scripts/test-managed-deployment-package.js`

Expected: FAIL，指出安装器仍使用 `$APPDATA` 或终态引导文件未清理。

- [ ] **Step 3: 修改安装器复制目标**

安装器使用 `$COMMONAPPDATA`，创建固定目录并把注册文件复制为固定名；对这个短期 bearer 文件设置 SYSTEM-only ACL。复制或 ACL 失败必须在令牌使用前中止，日志不得包含源内容。

- [ ] **Step 4: 分类注册错误并清理引导文件**

`postJson()` 解析小型 JSON 错误响应，将令牌已使用、撤销、过期映射为稳定终态。`ManagementAgentRuntime.ensureClient()`：

```ts
try {
  registration = await enrollment.enroll(bootstrap, version)
  removeBootstrap(path)
} catch (error) {
  if (isTerminalEnrollmentError(error)) removeBootstrap(path)
  throw error
}
```

网络错误、5xx 和超时保留文件并按现有有界退避重试。

- [ ] **Step 5: 已注册身份优先且禁止旁置接管**

存在有效 `registration.json` 时先删除固定暂存 bootstrap，再创建管理客户端；不得解析其中 tenantId、managementUrl 或 signingKeys。资源目录的旧内嵌 bootstrap 也不得覆盖注册状态。

- [ ] **Step 6: 运行客户端合同**

Run: `node scripts/test-agent-enrollment.js && node scripts/test-management-agent-runtime.js && node scripts/test-managed-deployment-package.js`

Expected: PASS。

- [ ] **Step 7: 提交本任务**

```powershell
git add src/electron/build/installer.nsh src/electron/main/modules/agent_enrollment.ts src/electron/main/modules/management_agent_runtime.ts scripts/test-agent-enrollment.js scripts/test-management-agent-runtime.js scripts/test-managed-deployment-package.js
git commit -m "feat(agent): securely consume deployment enrollment files"
```

## Task 6：签名管理地址迁移

**Files:**
- Modify: `src/electron/main/modules/managed_policy.ts`
- Modify: `src/electron/main/modules/managed_policy_runtime.ts`
- Modify: `src/electron/main/modules/agent_enrollment.ts`
- Modify: `src/electron/main/modules/management_agent_runtime.ts`
- Modify: `src/management/src/policy/policy_compiler.ts`
- Test: `scripts/test-management-endpoint-migration.js`
- Test: `scripts/test-management-protocol.js`

- [ ] **Step 1: 写迁移状态机失败测试**

覆盖 IP 变化但 origin 不变无需迁移；域名迁移必须来自已验证策略，并绑定旧 origin、新 HTTPS origin、新 trustAnchorSha256、生效/回滚时间和更高 generation。探测新端点 mTLS 成功后才落盘；失败保持旧 registration；重放和降 generation 拒绝。

- [ ] **Step 2: 运行测试并确认失败**

Run: `node scripts/test-management-endpoint-migration.js`

Expected: FAIL with missing migration schema or handler。

- [ ] **Step 3: 扩展签名策略 schema**

在 `management` 中新增可选精确对象：

```ts
migration?: {
  fromOrigin: string
  toOrigin: string
  trustAnchorSha256: string
  effectiveAt: string
  rollbackUntil: string
}
```

校验 HTTPS origin、64 位指纹、时间窗口和未知字段。签名仍覆盖完整 policy envelope。

- [ ] **Step 4: 实现探测与原子切换**

先用现有设备证书和新 trust anchor 调用新端点 `/api/v1/agent/policy` 或专用 probe；响应必须解析为同 tenantId/deviceId 的有效签名策略。成功后 `AgentEnrollment.updateManagementEndpoint()` 原子更新 registration；失败不写临时状态。

- [ ] **Step 5: 验证迁移和回滚边界**

Run: `node scripts/test-management-endpoint-migration.js && node scripts/test-management-protocol.js`

Expected: PASS。

- [ ] **Step 6: 提交本任务**

```powershell
git add src/electron/main/modules/managed_policy.ts src/electron/main/modules/managed_policy_runtime.ts src/electron/main/modules/agent_enrollment.ts src/electron/main/modules/management_agent_runtime.ts src/management/src/policy/policy_compiler.ts scripts/test-management-endpoint-migration.js scripts/test-management-protocol.js
git commit -m "feat(agent): migrate management origins through signed policy"
```

## Task 7：管理端发布页面

**Files:**
- Create: `src/management/web/src/stores/client_releases.ts`
- Create: `src/management/web/src/views/ClientReleasesView.vue`
- Modify: `src/management/web/src/router.ts`
- Modify: `src/management/web/src/App.vue`
- Modify: `src/management/web/src/views/DevicesView.vue`
- Create: `src/management/web/test/client-releases.test.ts`
- Modify: `src/management/web/test/devices.test.ts`

- [ ] **Step 1: 写页面失败测试**

测试 system_admin 能看到“客户端发布”，其他角色没有入口；必须同时选择 EXE 和 `.psup` 才能上传；页面显示版本、哈希摘要、签名状态和发布状态；生成部署包触发文件下载；错误为中文且不展示内部路径。Devices 页面不再提供裸注册 JSON 下载。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management test:web -- client-releases.test.ts devices.test.ts`

Expected: FAIL，页面或路由不存在。

- [ ] **Step 3: 实现 Pinia store**

store 管理列表、上传进度、状态变更和下载 busy 状态。上传使用 `FormData`；ZIP 下载从 `Content-Disposition` 提取经过清理的文件名，使用 object URL 后立即 revoke。不得把下载响应或 enrollment 内容写入 localStorage/sessionStorage。

- [ ] **Step 4: 实现发布页面和导航**

页面采用现有安静的运维控制台风格，不展示 JSON 编辑器。上传控件明确要求两个文件；操作按钮为“发布”“停用”“生成部署包”。生成完成显示“此部署包只允许一台设备在 24 小时内注册一次”。

- [ ] **Step 5: 删除 Devices 页裸 JSON 逻辑**

移除 `downloadRegistration()` 及对应按钮，改为 system_admin 可跳转到 `/client-releases` 的文本命令按钮。避免保留两种注册文件生成入口。

- [ ] **Step 6: 验证 Web**

Run: `pnpm --dir src/management test:web && pnpm --dir src/management typecheck && pnpm --dir src/management build:web`

Expected: 所有 Web tests、类型检查和构建通过。

- [ ] **Step 7: 提交本任务**

```powershell
git add src/management/web/src/stores/client_releases.ts src/management/web/src/views/ClientReleasesView.vue src/management/web/src/router.ts src/management/web/src/App.vue src/management/web/src/views/DevicesView.vue src/management/web/test/client-releases.test.ts src/management/web/test/devices.test.ts
git commit -m "feat(console): manage downloadable client deployment packages"
```

## Task 8：服务运行环境、清理和容量门禁

**Files:**
- Modify: `src/management/src/config.ts`
- Modify: `src/management/src/server.ts`
- Modify: `src/management/Dockerfile`
- Modify: `src/management/README.md`
- Create: `src/management/test/client_release_cleanup.test.ts`

- [ ] **Step 1: 写配置和清理失败测试**

要求 `PS_CLIENT_RELEASE_STORAGE_PATH`、`PS_CLIENT_RELEASE_KEYS_PATH`、`PS_CLIENT_RELEASE_SIGNER_SHA256`、`PS_OSSLSIGNCODE_PATH`；路径、指纹或公钥文档无效时启动 fail closed。清理测试证明只删除超过 TTL 的临时上传/ZIP，不删除被发布记录引用的对象。

- [ ] **Step 2: 运行测试并确认失败**

Run: `pnpm --dir src/management exec node --test test/client_release_cleanup.test.ts test/database.test.mjs`

Expected: FAIL，配置字段不存在。

- [ ] **Step 3: 接入启动与周期清理**

服务启动时创建并校验 storage root、读取 public key 文档、确认 `osslsigncode` 可执行。启动清理一次，之后每小时清理临时目录；shutdown 清理 timer。存储剩余空间低于“最大上传大小 + 1 GiB”时上传前返回 `CLIENT_RELEASE_STORAGE_LOW`。

- [ ] **Step 4: 更新容器**

Docker runtime 安装固定发行版的 `osslsigncode`，创建 `/var/lib/personalsafer/releases`，由 uid 10001 写入。发布存储挂载为持久卷；私钥不进入镜像，公钥文档只读挂载。

- [ ] **Step 5: 更新中文部署文档**

记录上传发布流程、ZIP 单设备边界、所有新环境变量、DNS/IP 迁移和域名迁移流程、磁盘容量和备份要求。明确发布文件存储与 PostgreSQL 必须一起备份。

- [ ] **Step 6: 验证配置和清理**

Run: `pnpm --dir src/management exec node --test test/client_release_cleanup.test.ts test/database.test.mjs`

Expected: PASS。

- [ ] **Step 7: 提交本任务**

```powershell
git add src/management/src/config.ts src/management/src/server.ts src/management/Dockerfile src/management/README.md src/management/test/client_release_cleanup.test.ts
git commit -m "chore(management): harden client release storage runtime"
```

## Task 9：完整验证、构建与部署

**Files:**
- Modify: `scripts/test-managed-deployment-package.js`
- Modify: `docs/superpowers/plans/2026-08-13-managed-client-deployment-package.md`

- [ ] **Step 1: 运行管理端完整测试**

Run: `pnpm --dir src/management test`

Expected: 全部通过；仅要求真实 PostgreSQL URL 的既有集成门禁可明确 skip。

- [ ] **Step 2: 运行类型检查和 Web 构建**

Run: `pnpm --dir src/management typecheck && pnpm --dir src/management build`

Expected: PASS，`dist` 与 Web 静态产物生成。

- [ ] **Step 3: 运行客户端合同和 Electron 构建**

Run:

```powershell
node scripts/test-agent-enrollment.js
node scripts/test-management-agent-runtime.js
node scripts/test-management-endpoint-migration.js
node scripts/test-managed-deployment-package.js
pnpm --dir src/electron build
```

Expected: 全部 PASS；Electron 构建不要求重新签发发布 EXE，但不得破坏现有安装器脚本。

- [ ] **Step 4: 执行真实 PostgreSQL 并发门禁**

在专用测试数据库设置 `PS_TEST_DATABASE_URL`，运行令牌并发注册和发布状态事务测试。Expected: 同一部署令牌两个并发注册请求仅一个成功；撤销与消费竞争只有一个终态。

- [ ] **Step 5: 执行真实大文件和断线测试**

上传当前约 220 MiB 签名 EXE 和匹配 `.psup`，记录管理服务峰值 RSS；生成 ZIP 并在下载中途断开。Expected: RSS 增量受限，发布文件哈希不变，令牌仍为未使用且可由管理员撤销，临时 ZIP 被清理。

- [ ] **Step 6: 验证真实安装注册**

从管理端下载 ZIP，在干净 Windows VM 解压三文件并安装。Expected: Broker 使用旁置注册文件完成 mTLS 注册；服务器出现一台新设备；ProgramData 暂存文件被删除；同一 ZIP 在第二台 VM 注册稳定失败且不泄露令牌。

- [ ] **Step 7: 验证地址迁移**

先只切换 DNS A/AAAA，确认客户端无需重注册；再在测试环境下发签名域名迁移策略，确认探测成功后切换。注入错误 trust anchor 时必须保留旧 origin。

- [ ] **Step 8: 部署管理服务并执行就绪检查**

先部署数据库迁移和带持久卷的新服务，再上传当前客户端 `EXE + .psup`。检查 `/readyz` 为 200，生成一个 ZIP 并下载校验三文件哈希。部署失败必须自动回滚应用版本，但不得回滚已应用的向前兼容迁移。

- [ ] **Step 9: 最终差异与敏感信息检查**

Run:

```powershell
git diff --check
rg -n "enrollmentToken|PS_MASTER_KEY|PRIVATE KEY" src/management/dist src/management/web/dist
```

Expected: `diff --check` 无输出；构建产物不包含真实注册令牌、master key 或私钥。

- [ ] **Step 10: 提交验证记录**

```powershell
git add scripts/test-managed-deployment-package.js docs/superpowers/plans/2026-08-13-managed-client-deployment-package.md
git commit -m "test: verify managed client deployment packages"
```

## 自审结果

- 规格覆盖：发布上传、双文件校验、不可变版本、单设备一次令牌、24 小时边界、动态 ZIP、撤销、客户端消费、DNS/IP 迁移、签名域名迁移、页面、审计、清理和真实 VM 验收均有对应任务。
- 类型一致性：发布主键统一使用 `clientReleaseId`/`client_release_id`；sidecar 使用现有八字段契约；注册 token 始终由 `EnrollmentService` 创建和消费。
- 安全边界：管理端 Linux Authenticode 校验有明确生产适配器；上传和 ZIP 全程流式；公开 API 不返回存储路径；明文令牌只存在于单次响应构建期间。
- 非目标保持：不制作自解压引导器、不批量预生成 ZIP、不允许旁置文件接管已注册设备、不实现跨租户迁移。
