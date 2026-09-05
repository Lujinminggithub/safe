# Simplified Client Distribution and Controlled Uninstall Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace EXE+PSUP per-device deployment packages with a system-admin-only single-EXE release flow, an unauthenticated stable latest ZIP, tokenless immediate device enrollment, deterministic persisted device IDs, and unchanged online/offline uninstall authorization gates.

**Architecture:** Store each EXE and generated two-file ZIP as immutable SHA-256 objects, then atomically switch a tenant-scoped current release pointer. Generate a non-secret bootstrap document at publish time. Derive the management device ID once from tenant ID, normalized physical MAC addresses, and SMBIOS UUID, while retaining random installation IDs and certificate-based mTLS identity.

**Tech Stack:** TypeScript, Fastify, PostgreSQL migrations, Node.js streams/crypto, archiver ZIP store mode, Vue 3/Pinia/Vitest, Electron, Windows native C++/NSIS, Node test runner.

---

### Task 1: Add package release and installation-instance schema

**Files:**
- Create: `src/management/src/migrations/007_simple_client_packages.sql`
- Create: `src/management/test/simple_client_package_schema.test.ts`
- Modify: `src/management/test/pg_mem.ts`

- [ ] **Step 1: Write the failing migration test**

Create a test that runs migrations and asserts `client_package_releases` has tenant-scoped unique version and ZIP hash constraints, `client_package_current` has one row per tenant and a release FK, and `device_installations` uniquely binds `(device_id, installation_id)`.

```ts
await assert.rejects(() => db.query(`insert into client_package_releases(... zip_sha256 ...) values(..., 'bad')`))
await db.query(`insert into client_package_current(tenant_id, release_id) values($1,$2)`, [tenant, releaseId])
await assert.rejects(() => db.query(`insert into client_package_current(tenant_id, release_id) values($1,$2)`, [tenant, other]))
```

- [ ] **Step 2: Run the schema test and verify RED**

Run: `node --test src/management/test/simple_client_package_schema.test.ts`

Expected: FAIL because migration/table `client_package_releases` does not exist.

- [ ] **Step 3: Add migration 007**

Define:

```sql
create table client_package_releases (
  id text primary key,
  tenant_id text not null,
  version text not null,
  executable_name text not null,
  executable_sha256 text not null check (executable_sha256 ~ '^[a-f0-9]{64}$'),
  executable_size bigint not null check (executable_size > 0),
  executable_object_key text not null,
  zip_name text not null,
  zip_sha256 text not null check (zip_sha256 ~ '^[a-f0-9]{64}$'),
  zip_size bigint not null check (zip_size > 0),
  zip_object_key text not null,
  bootstrap_json jsonb not null,
  created_by text not null references admin_users(id),
  created_at timestamptz not null default now(),
  unique(tenant_id, version),
  unique(tenant_id, executable_sha256)
);
create table client_package_current (
  tenant_id text primary key,
  release_id text not null references client_package_releases(id),
  updated_by text references admin_users(id),
  updated_at timestamptz not null default now()
);
create table device_installations (
  id text primary key,
  tenant_id text not null,
  device_id text not null references devices(id) on delete cascade,
  installation_id text not null,
  public_key_sha256 text not null check (public_key_sha256 ~ '^[a-f0-9]{64}$'),
  created_at timestamptz not null default now(),
  unique(device_id, installation_id)
);
```

- [ ] **Step 4: Run schema tests**

Expected: PASS, including FK, uniqueness, invalid hash, and cross-tenant cases.

### Task 2: Implement immutable EXE-to-ZIP publishing service

**Files:**
- Create: `src/management/src/client_release/simple_package_service.ts`
- Create: `src/management/test/simple_package_service.test.ts`
- Modify: `src/management/src/client_release/client_release_store.ts`

- [ ] **Step 1: Write service RED tests**

Cover single EXE input, streamed hash, exact two ZIP entries, bootstrap exact fields/no secrets, automatic current pointer switch, rollback activation, upload/audit failure preserving old pointer, and retaining only three ZIP releases.

```ts
const release = await service.publish({ tempName, executableName: 'PersonalSafer Setup 2.0.0.exe', actorId })
assert.equal((await service.current()).id, release.id)
assert.deepEqual(zipEntries(release), ['PersonalSafer Setup 2.0.0.exe', 'PersonalSafer-bootstrap.json'])
assert.equal(JSON.stringify(readBootstrap(release)).includes('token'), false)
```

- [ ] **Step 2: Run RED**

Expected: `ERR_MODULE_NOT_FOUND simple_package_service.ts`.

- [ ] **Step 3: Extend the object store minimally**

Add `publishGeneratedFile(path, expectedMaximum)` and `openStoredObject(objectKey, sha256, size)` using the existing private staging, lstat, no-symlink, hash verification, hard-link no-replace, fsync, and immutable object-key rules.

- [ ] **Step 4: Implement `SimplePackageService`**

Public methods:

```ts
publish(input: { tempName: string; executableName: string; actorId: string; sourceIp: string }): Promise<PackageReleaseDto>
list(): Promise<PackageReleaseDto[]>
current(): Promise<PackageReleaseDto | null>
activate(id: string, audit: { actorId: string; sourceIp: string }): Promise<PackageReleaseDto>
openCurrent(): Promise<{ dto: PackageReleaseDto; stream: Readable }>
```

Generate canonical bootstrap from configured management origin, tenant ID, CA fingerprint, and policy/task/uninstall public keys. Use archiver store mode. Insert release, audit, and current-pointer upsert in one database transaction after both immutable objects exist. Cleanup DB rows/object references older than the newest three without deleting the current release.

- [ ] **Step 5: Run service tests**

Expected: PASS for atomic current pointer, rollback, concurrent publish serialization, exact ZIP entries, failure preservation, and retention.

### Task 3: Replace management release APIs and add stable public download

**Files:**
- Create: `src/management/src/routes/admin_simple_packages.ts`
- Create: `src/management/src/routes/public_client_package.ts`
- Create: `src/management/test/simple_package_routes.test.ts`
- Modify: `src/management/src/app.ts`
- Modify: `src/management/src/server.ts`
- Modify: `src/management/src/routes/admin_client_releases.ts`
- Modify: `src/management/src/error_handler.ts`

- [ ] **Step 1: Write route RED tests**

Assert only system_admin can upload/activate, upload accepts exactly one `installer` file, public GET requires no cookie, response includes length/ETag/nosniff, and old upload/deployment endpoints return 410.

- [ ] **Step 2: Run RED**

Expected: new routes return 404 and old routes remain active.

- [ ] **Step 3: Implement admin routes**

```text
POST /api/v1/client-package-releases
GET  /api/v1/client-package-releases
GET  /api/v1/client-package-current
POST /api/v1/client-package-releases/:id/activate
```

Require `system_admin` through existing permission checks and CSRF for mutations. Keep upload streaming and total-size capacity gates.

- [ ] **Step 4: Implement public route**

`GET /downloads/PersonalSafer-latest.zip` resolves the current pointer once, opens the immutable verified object, sets `Content-Length`, `application/zip`, attachment filename, ETag, `nosniff`, and streams it. Return 404 with no current release and stable 503 for corrupt/missing objects.

- [ ] **Step 5: Retire old APIs**

Make EXE+PSUP upload, publish/disable, deployment package creation/download, enrollment token create/revoke return `410 Gone` with stable `CLIENT_RELEASE_LEGACY_RETIRED`.

- [ ] **Step 6: Wire server and run route tests**

Expected: all new route tests PASS; legacy route tests updated to assert 410.

### Task 4: Simplify the management release UI

**Files:**
- Modify: `src/management/web/src/stores/client_releases.ts`
- Modify: `src/management/web/src/views/ClientReleasesView.vue`
- Modify: `src/management/web/test/client-releases.test.ts`

- [ ] **Step 1: Write UI RED tests**

Assert no PSUP/signature/deployment-token controls, one EXE upload, upload progress, fixed public URL copy action, current release marker, exactly three history rows, and system-admin activation.

- [ ] **Step 2: Run RED**

Expected: old PSUP picker and deployment records are still present.

- [ ] **Step 3: Replace store contracts**

Use `PackageRelease { id, version, executableName, executableSha256, executableSize, zipSha256, zipSize, createdBy, createdAt, current }`. Upload one FormData field, load release/current endpoints, and activate historical releases.

- [ ] **Step 4: Replace view**

Render one-file upload, current metadata, fixed `/downloads/PersonalSafer-latest.zip` with copy button, and three-version history. Preserve operation-level re-entry guards and Chinese safe errors.

- [ ] **Step 5: Run web tests/typecheck/build**

Expected: Vitest PASS, vue-tsc PASS, Vite web build PASS.

### Task 5: Derive and persist deterministic device IDs

**Files:**
- Create: `src/electron/main/modules/device_management_id.ts`
- Create: `scripts/test-device-management-id.js`
- Modify: `src/electron/main/modules/agent_enrollment.ts`
- Modify: `src/electron/main/modules/computer_information.ts`

- [ ] **Step 1: Write RED contract**

Test MAC normalization, virtual adapter exclusion, ordering independence, tenant/SMBIOS domain separation, empty identity rejection, and persistence preventing changes after adapter replacement.

- [ ] **Step 2: Run RED**

Expected: module missing.

- [ ] **Step 3: Implement derivation**

```ts
deriveDeviceManagementId({ tenantId, smbiosUuid, adapters }): string
```

Normalize globally administered physical MACs, sort/dedupe, normalize a non-placeholder SMBIOS UUID, hash the exact domain-separated payload, and return canonical base64url SHA-256. Add `loadOrCreateDeviceId()` that atomically persists the derived result in registration state.

- [ ] **Step 4: Run contract**

Expected: PASS with deterministic known-answer and persisted-value tests.

### Task 6: Remove enrollment tokens from bootstrap and client registration

**Files:**
- Modify: `src/electron/main/modules/enrollment_bootstrap.ts`
- Modify: `src/electron/main/modules/agent_enrollment.ts`
- Modify: `src/electron/main/modules/management_agent_runtime.ts`
- Modify: `src/electron/build/installer.nsh`
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `scripts/test-managed-deployment-package.js`
- Modify: `scripts/test-agent-enrollment.js`

- [ ] **Step 1: Write client RED tests**

Change bootstrap exact fields to omit `enrollmentToken`; require filename `PersonalSafer-bootstrap.json`; require enrollment POST body `{ deviceId, csrPem, installationId, deviceName, agentVersion, publicKeySha256 }`; prove logs/argv never contain secrets.

- [ ] **Step 2: Run RED**

Expected: parser requires enrollmentToken and installer requires old filename.

- [ ] **Step 3: Update TypeScript bootstrap/enrollment**

Strictly parse the five non-secret root fields. Derive/load deviceId before CSR submission. Keep random installationId. POST without a token and save returned certificate atomically.

- [ ] **Step 4: Update native bootstrap staging**

Validate exact non-secret fields in C++, derive the fixed sibling `PersonalSafer-bootstrap.json` from the verified signed launcher, and atomically stage to ProgramData. Preserve reparse, file-identity, 64 KiB, ACL, rollback, and secure cleanup checks.

- [ ] **Step 5: Run client contracts and native build**

Expected: enrollment/bootstrap contracts PASS; `PersonalSaferBroker` rebuild 0 errors; installer contract confirms bootstrap validation occurs before maintenance.

### Task 7: Implement tokenless immediate server enrollment

**Files:**
- Modify: `src/management/src/pki/enrollment.ts`
- Modify: `src/management/src/routes/agent_enrollment.ts`
- Modify: `src/management/test/enrollment.test.mjs`
- Modify: `src/management/test/admin_auth_routes.test.mjs`

- [ ] **Step 1: Write server RED tests**

Cover immediate activation without token, deterministic device ID validation, `(deviceId, installationId, publicKeySha256)` idempotency, same device/new installation separation, tenant mismatch, malformed CSR, conflicting public key, and request bounds.

- [ ] **Step 2: Run RED**

Expected: route rejects missing token.

- [ ] **Step 3: Add `enrollDirect` transaction**

Validate canonical base64url deviceId and UUID-like installation ID. Lock the installation identity, return the existing certificate for an exact idempotent retry, reject a different public key for an existing installation, insert/update the device as immediately active (`attention` until first health report), issue the certificate, and insert `device_installations` plus audit in one transaction.

- [ ] **Step 4: Replace agent route body**

Accept exact fields only and call `enrollDirect`; do not retain a token fallback on the public route. Keep token methods only as historical/internal code until migration cleanup.

- [ ] **Step 5: Run enrollment and management tests**

Expected: direct enrollment tests PASS and certificate rotation/mTLS tests remain green.

### Task 8: Preserve and regression-test both uninstall authorization modes

**Files:**
- Modify: `src/management/test/uninstall_authorization.test.ts`
- Modify: `scripts/test-uninstall-authorization.js`
- Modify: `scripts/test-uninstall-installer-gate.js`
- Modify only if tests expose a defect: `src/management/src/uninstall/uninstall_authorization_service.ts`, `src/electron/main/modules/uninstall_authorization.ts`, `src/native/src/broker/uninstall_authorization.cpp`

- [ ] **Step 1: Add regression tests**

Assert online 8-digit/10-minute/single-use/device-lock behavior and offline Ed25519/24-hour/device+installation/scope/nonce replay behavior after tokenless enrollment changes.

- [ ] **Step 2: Run tests before changes**

Expected: PASS unless integration contracts still assume enrollment tokens. If a behavior test fails, fix only the exposed integration defect.

- [ ] **Step 3: Verify all uninstall entrances**

Run native installer gate and confirm silent uninstall cannot reach service stop, driver maintenance, or directory deletion before authorization consumption.

### Task 9: Integration, migration, and release verification

**Files:**
- Modify: `src/management/README.md`
- Modify: `scripts/test-bootstrap-uninstall-boundaries.js`
- Create: `scripts/test-simple-client-distribution.js`

- [ ] **Step 1: Add cross-component contract**

Exercise upload EXE → immutable two-entry ZIP → public download → bootstrap parse → tokenless direct enrollment → repeated enrollment idempotency. Assert no PSUP, enrollment token, signer fingerprint, or secret appears in ZIP/API/audit/log output.

- [ ] **Step 2: Update Chinese operations documentation**

Document system-admin upload, stable public URL, last-three rollback, accepted public-download/direct-registration risks, backups, storage capacity, and online/offline uninstall workflows.

- [ ] **Step 3: Run full gates**

Run management focused tests, full tests, typecheck, web tests/build, Electron TypeScript/Vite build, client/native contracts, native Broker rebuild, and `git diff --check`.

- [ ] **Step 4: Perform Windows VM acceptance**

Download from the stable URL, install, verify immediate device activation and deterministic persisted deviceId, then separately validate online code uninstall, offline text/file uninstall, unauthorized `/S` rejection, new release pointer switch, active-download integrity, and rollback.

