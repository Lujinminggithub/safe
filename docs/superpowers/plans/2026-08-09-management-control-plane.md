# PersonalSafer Management Control Plane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Docker-deployable single-tenant management API that authenticates administrators, enrolls devices, compiles and signs policy JSON, receives endpoint state, and issues bounded remote tasks.

**Architecture:** A focused TypeScript service owns PostgreSQL-backed authoritative state and uses Redis only for transient notifications, presence, rate limits, and leases. Fastify exposes separate administrator and mTLS Agent routes; policy signing and task signing are pure domain modules with deterministic tests.

**Tech Stack:** Node.js 22, TypeScript, Fastify, PostgreSQL, Redis, TypeBox/AJV, Argon2id, otplib, Node crypto, node:test, Docker Compose.

---

### Task 1: Scaffold the management service and protocol contracts

**Files:**
- Create: `src/management/package.json`
- Create: `src/management/tsconfig.json`
- Create: `src/management/src/protocol.ts`
- Create: `src/management/test/protocol.test.ts`

- [ ] **Step 1: Write the failing protocol test**

```ts
import test from 'node:test'
import assert from 'node:assert/strict'
import { parseAgentHello, parseRemoteTask } from '../src/protocol.js'

test('accepts a bounded Agent hello and rejects arbitrary commands', () => {
  assert.equal(parseAgentHello({ type: 'hello', protocolVersion: 1, deviceId: 'dev-1', policyGeneration: 4 }).deviceId, 'dev-1')
  assert.throws(() => parseRemoteTask({ taskId: 't-1', type: 'command', payload: { command: 'cmd.exe' } }), /TASK_TYPE_UNSUPPORTED/)
})
```

- [ ] **Step 2: Add the package scripts and strict compiler settings**

```json
{
  "name": "@personalsafer/management",
  "private": true,
  "type": "module",
  "scripts": {
    "build": "tsc -p tsconfig.json",
    "test": "tsx --test test/**/*.test.ts",
    "typecheck": "tsc -p tsconfig.json --noEmit"
  }
}
```

- [ ] **Step 3: Implement bounded protocol parsers**

```ts
export const REMOTE_TASK_TYPES = ['policy_refresh', 'quick_scan', 'full_scan', 'signature_update', 'diagnostics',
  'file_quarantine', 'file_restore', 'process_terminate', 'network_isolate', 'network_release', 'client_repair',
  'client_upgrade'] as const

export function parseRemoteTask(value: unknown): RemoteTaskEnvelope {
  const task = ownRecord(value, 'TASK_INVALID')
  if (!REMOTE_TASK_TYPES.includes(task.type as RemoteTaskType)) throw new Error('TASK_TYPE_UNSUPPORTED')
  if ('command' in ownRecord(task.payload ?? {}, 'TASK_PAYLOAD_INVALID')) throw new Error('TASK_PAYLOAD_COMMAND_FORBIDDEN')
  return validateTaskBounds(task)
}
```

- [ ] **Step 4: Run the test and typecheck**

Run: `pnpm --dir src/management test && pnpm --dir src/management typecheck`
Expected: protocol test passes and TypeScript reports no errors.

- [ ] **Step 5: Commit**

```bash
git add src/management/package.json src/management/tsconfig.json src/management/src/protocol.ts src/management/test/protocol.test.ts
git commit -m "feat(management): add bounded control protocol"
```

### Task 2: Add configuration, PostgreSQL migrations, and repositories

**Files:**
- Create: `src/management/src/config.ts`
- Create: `src/management/src/database.ts`
- Create: `src/management/src/migrations/001_initial.sql`
- Create: `src/management/src/repositories/device_repository.ts`
- Create: `src/management/src/repositories/policy_repository.ts`
- Create: `src/management/src/repositories/task_repository.ts`
- Create: `src/management/test/database.test.ts`

- [ ] **Step 1: Write repository integration tests against a disposable PostgreSQL database**

```ts
test('policy generations are monotonic and published versions are immutable', async () => {
  const first = await policies.publish({ canonicalJson: '{}', signature: 'sig-1', actorId: adminId })
  const second = await policies.publish({ canonicalJson: '{"enabled":true}', signature: 'sig-2', actorId: adminId })
  assert.equal(second.generation, first.generation + 1)
  await assert.rejects(() => policies.replacePublished(first.id, '{}'), /POLICY_IMMUTABLE/)
})
```

- [ ] **Step 2: Create the initial migration**

Create tables for `admin_users`, `admin_sessions`, `devices`, `device_certificates`, `enrollment_tokens`,
`policy_drafts`, `policy_versions`, `policy_assignments`, `device_health_samples`, `security_events`,
`remote_tasks`, `scan_tasks`, and `audit_log`. Add unique indexes for device certificate fingerprint, policy generation,
event `(device_id, sequence)`, and task idempotency key.

- [ ] **Step 3: Implement transaction-scoped repositories**

```ts
export async function nextPolicyGeneration(client: PoolClient): Promise<number> {
  const row = await client.query<{ generation: string }>(
    `insert into policy_generation(singleton, generation) values(true, 1)
     on conflict(singleton) do update set generation = policy_generation.generation + 1
     returning generation`,
  )
  return Number(row.rows[0].generation)
}
```

- [ ] **Step 4: Run migration and repository tests**

Run: `pnpm --dir src/management test -- database.test.ts`
Expected: migrations apply twice without error and repository invariants pass.

- [ ] **Step 5: Commit**

```bash
git add src/management/src/config.ts src/management/src/database.ts src/management/src/migrations src/management/src/repositories src/management/test/database.test.ts
git commit -m "feat(management): add persistent control-plane stores"
```

### Task 3: Implement administrator authentication, TOTP, RBAC, and audit

**Files:**
- Create: `src/management/src/auth/passwords.ts`
- Create: `src/management/src/auth/totp.ts`
- Create: `src/management/src/auth/sessions.ts`
- Create: `src/management/src/auth/authorization.ts`
- Create: `src/management/src/routes/admin_auth.ts`
- Create: `src/management/src/audit.ts`
- Create: `src/management/test/admin_auth.test.ts`

- [ ] **Step 1: Write failing login and role tests**

```ts
test('requires password and TOTP and denies an auditor policy publication', async () => {
  const login = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { username: 'auditor', password, totp } })
  assert.equal(login.statusCode, 200)
  const publish = await app.inject({ method: 'POST', url: '/api/v1/policies/publish', cookies: login.cookies })
  assert.equal(publish.statusCode, 403)
})
```

- [ ] **Step 2: Implement Argon2id password verification and encrypted TOTP secrets**

Password parameters must be configurable and bounded. TOTP secrets use AES-256-GCM with `PS_MASTER_KEY`; recovery codes are stored only as Argon2id hashes.

- [ ] **Step 3: Implement opaque database sessions and fixed roles**

```ts
export type AdminRole = 'system_admin' | 'policy_admin' | 'auditor'
export const ROLE_PERMISSIONS: Record<AdminRole, readonly Permission[]> = {
  system_admin: ALL_PERMISSIONS,
  policy_admin: ['device.read', 'policy.read', 'policy.write', 'policy.publish', 'event.read', 'task.scan'],
  auditor: ['device.read', 'policy.read', 'event.read', 'task.read', 'audit.read'],
}
```

- [ ] **Step 4: Add CSRF, secure Cookie, lockout, and append-only audit assertions**

Run: `pnpm --dir src/management test -- admin_auth.test.ts`
Expected: invalid TOTP, missing CSRF, locked account, and forbidden role cases return stable 4xx codes; successful actions append audit rows.

- [ ] **Step 5: Commit**

```bash
git add src/management/src/auth src/management/src/routes/admin_auth.ts src/management/src/audit.ts src/management/test/admin_auth.test.ts
git commit -m "feat(management): secure administrator access"
```

### Task 4: Implement enrollment and device certificate lifecycle

**Files:**
- Create: `src/management/src/pki/certificate_authority.ts`
- Create: `src/management/src/pki/enrollment.ts`
- Create: `src/management/src/routes/agent_enrollment.ts`
- Create: `src/management/src/routes/admin_enrollment.ts`
- Create: `src/management/test/enrollment.test.ts`

- [ ] **Step 1: Write one-time and concurrent-token tests**

```ts
test('an enrollment token can be consumed exactly once', async () => {
  const [a, b] = await Promise.all([enroll(token, csr), enroll(token, csr)])
  assert.equal([a.statusCode, b.statusCode].sort().join(','), '201,409')
})
```

- [ ] **Step 2: Implement hashed short-lived tokens and CSR validation**

Reject reused, expired, overlong, weak-key, wrong-subject, and malformed requests. Bind the issued certificate SAN to the generated `deviceId`; never accept a client-selected device ID.

- [ ] **Step 3: Implement certificate rotation and revocation repositories**

Rotation requires the current valid device certificate. The old certificate remains valid only until the new certificate passes a health probe or the overlap window expires.

- [ ] **Step 4: Run PKI tests**

Run: `pnpm --dir src/management test -- enrollment.test.ts`
Expected: enrollment, replay rejection, rotation, revocation, and CA restart persistence pass.

- [ ] **Step 5: Commit**

```bash
git add src/management/src/pki src/management/src/routes/agent_enrollment.ts src/management/src/routes/admin_enrollment.ts src/management/test/enrollment.test.ts
git commit -m "feat(management): enroll devices with managed certificates"
```

### Task 5: Compile, validate, sign, publish, and roll back policies

**Files:**
- Create: `src/management/src/policy/policy_form.ts`
- Create: `src/management/src/policy/policy_compiler.ts`
- Create: `src/management/src/policy/canonical_json.ts`
- Create: `src/management/src/policy/policy_signer.ts`
- Create: `src/management/src/routes/admin_policies.ts`
- Create: `src/management/src/routes/agent_policy.ts`
- Create: `src/management/test/policy_publish.test.ts`

- [ ] **Step 1: Write failing compilation and rollback tests**

```ts
test('explicitly disables modules and rolls back with a higher generation', async () => {
  const published = await publishPolicy({ dlp: { enabled: false }, edr: { enabled: true, mode: 'balanced' }, audit: { enabled: true } })
  assert.equal(published.envelope.protection.dlp.enabled, false)
  const rollback = await rollbackPolicy(published.previousVersionId)
  assert.ok(rollback.generation > published.generation)
})
```

- [ ] **Step 2: Implement strict form schemas and deterministic compiler output**

Unknown fields fail validation. The compiler maps friendly modes to existing `protection`, `detections`, `responses`, `agent`, and `management` sections without exposing raw kernel fields.

- [ ] **Step 3: Implement canonical JSON and Ed25519 signatures**

```ts
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  return `{${Object.keys(value as object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson((value as Record<string, unknown>)[key])}`).join(',')}}`
}
```

- [ ] **Step 4: Add ETag Agent policy retrieval and immutable publication**

Run: `pnpm --dir src/management test -- policy_publish.test.ts`
Expected: compilation fixtures match snapshots, signatures verify, stale ETags return 304, and lower generations are never emitted.

- [ ] **Step 5: Commit**

```bash
git add src/management/src/policy src/management/src/routes/admin_policies.ts src/management/src/routes/agent_policy.ts src/management/test/policy_publish.test.ts
git commit -m "feat(management): publish signed endpoint policies"
```

### Task 6: Add Agent health, events, tasks, and WebSocket notifications

**Files:**
- Create: `src/management/src/redis.ts`
- Create: `src/management/src/routes/agent_health.ts`
- Create: `src/management/src/routes/agent_events.ts`
- Create: `src/management/src/routes/agent_tasks.ts`
- Create: `src/management/src/control_gateway.ts`
- Create: `src/management/src/task/task_signer.ts`
- Create: `src/management/src/routes/admin_tasks.ts`
- Create: `src/management/test/agent_channels.test.ts`

- [ ] **Step 1: Write channel idempotency and notification-loss tests**

```ts
test('duplicate event batches and task results are acknowledged once', async () => {
  assert.equal((await uploadEvents(batch)).accepted, 4)
  assert.equal((await uploadEvents(batch)).accepted, 0)
  assert.equal((await uploadTaskResult(result)).status, 'stored')
  assert.equal((await uploadTaskResult(result)).status, 'duplicate')
})
```

- [ ] **Step 2: Implement bounded health and event routes**

Authenticate every request from the mTLS certificate, not an untrusted device header. Enforce sequence, batch, decompression, timestamp, and payload-size limits before database writes.

- [ ] **Step 3: Implement structured task creation, leasing, and signed results**

Network isolation, file restore, process termination, repair, and upgrade require `system_admin`. Scan and signature update may be issued by `policy_admin`. Task leases expire and may be reclaimed without changing the idempotency key.

- [ ] **Step 4: Implement WSS hello, heartbeat, presence, and Redis pub/sub**

Redis loss must degrade notifications without breaking HTTPS polling. Reject oversized, replayed, tenant-mismatched, and unknown client messages.

- [ ] **Step 5: Run channel tests**

Run: `pnpm --dir src/management test -- agent_channels.test.ts`
Expected: health, event ACK, task lease, WebSocket reconnect, and Redis-disabled fallback cases pass.

- [ ] **Step 6: Commit**

```bash
git add src/management/src/redis.ts src/management/src/routes/agent_health.ts src/management/src/routes/agent_events.ts src/management/src/routes/agent_tasks.ts src/management/src/control_gateway.ts src/management/src/task src/management/src/routes/admin_tasks.ts src/management/test/agent_channels.test.ts
git commit -m "feat(management): add endpoint control channels"
```

### Task 7: Assemble the application and Docker deployment

**Files:**
- Create: `src/management/src/app.ts`
- Create: `src/management/src/server.ts`
- Create: `src/management/Dockerfile`
- Create: `deploy/management/docker-compose.yml`
- Create: `deploy/management/.env.example`
- Create: `deploy/management/README.md`
- Create: `src/management/test/app_health.test.ts`

- [ ] **Step 1: Write readiness and dependency-failure tests**

```ts
test('readiness requires PostgreSQL and signing keys but tolerates Redis degradation', async () => {
  assert.equal((await healthyApp.inject({ url: '/readyz' })).statusCode, 200)
  assert.equal((await noDatabaseApp.inject({ url: '/readyz' })).statusCode, 503)
  assert.equal((await noRedisApp.inject({ url: '/readyz' })).statusCode, 200)
})
```

- [ ] **Step 2: Assemble plugins, routes, request limits, and shutdown hooks**

Register authentication before administrator routes, mTLS identity before Agent routes, and a single error mapper returning stable codes without stack traces.

- [ ] **Step 3: Add a non-root multi-stage image and Compose health checks**

Compose mounts PostgreSQL data, Redis data, CA state, signing keys, and the server master key separately. `.env.example` contains names only, never real secrets.

- [ ] **Step 4: Run complete service verification**

Run: `pnpm --dir src/management test && pnpm --dir src/management typecheck && pnpm --dir src/management build`
Expected: all tests pass and `dist/server.js` is produced.

Run: `docker compose -f deploy/management/docker-compose.yml config`
Expected: configuration renders without missing variables or invalid mounts.

- [ ] **Step 5: Commit**

```bash
git add src/management/src/app.ts src/management/src/server.ts src/management/Dockerfile deploy/management src/management/test/app_health.test.ts
git commit -m "feat(management): package the control plane"
```
