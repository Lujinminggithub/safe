import assert from 'node:assert/strict'
import { join } from 'node:path'
import test from 'node:test'

import Fastify from 'fastify'
import '@fastify/cookie'
import { newDb } from 'pg-mem'

import { runMigrations } from '../src/database.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'
import { registerAdminUninstallRoutes } from '../src/routes/admin_uninstall.ts'
import { registerAgentUninstallRoutes } from '../src/routes/agent_uninstall.ts'
import { hasPermission } from '../src/auth/authorization.ts'
import { UninstallAuthorizationService } from '../src/uninstall/uninstall_authorization_service.ts'
import { deriveUninstallCodeHmacKey } from '../src/uninstall/uninstall_code_key.ts'
import { UninstallTicketSigner, uninstallTicketSigningPayload } from '../src/uninstall/uninstall_ticket_signer.ts'

const migrationDirectory = join(import.meta.dirname, '..', 'src', 'migrations')
const MASTER_KEY = Buffer.alloc(32, 0x5a)
const HMAC_KEY = deriveUninstallCodeHmacKey(MASTER_KEY, 'tenant-1')

async function fixture(now = new Date('2026-08-12T00:00:00.000Z')) {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  await pool.query(`
    insert into admin_users(id, username, password_hash, role, status)
    values('admin-1', 'admin', 'not-used', 'system_admin', 'active')
  `)
  await pool.query(`
    insert into devices(id, name, agent_version, state, last_seen_at, installation_id)
    values('device-1', 'HOST-1', '1.0.0.1', 'protected', $1, 'install-1')
  `, [now.toISOString()])
  const signer = await UninstallTicketSigner.generate('uninstall-key-1')
  const clock = { now }
  const service = new UninstallAuthorizationService({
    pool,
    tenantId: 'tenant-1',
    codeHmacKey: HMAC_KEY,
    ticketSigner: signer,
    now: () => clock.now,
  })
  return { pool, service, signer, clock }
}

test('issues an eight digit code and stores only its keyed fingerprint for ten minutes', async (t) => {
  const { pool, service, clock } = await fixture()
  t.after(async () => pool.end())

  const issued = await service.issue({
    deviceId: 'device-1',
    installationId: 'install-1',
    reason: 'Retire this endpoint',
    actorId: 'admin-1',
    ipAddress: '127.0.0.1',
  })

  assert.match(issued.code, /^\d{8}$/u)
  assert.equal(issued.expiresAt, new Date(clock.now.getTime() + 10 * 60_000).toISOString())
  const stored = await pool.query('select code_hash, reason from uninstall_authorizations where id = $1',
    [issued.authorizationId])
  assert.match(stored.rows[0].code_hash, /^[a-f0-9]{64}$/u)
  assert.notEqual(stored.rows[0].code_hash, issued.code)
  assert.equal(stored.rows[0].reason, 'Retire this endpoint')
  const audit = await pool.query('select action, details::text as details from audit_log')
  assert.deepEqual(audit.rows.map((row: { action: string }) => row.action), ['uninstall.authorization.issue'])
  assert.equal(audit.rows[0].details.includes(issued.code), false)
  assert.equal(audit.rows[0].details.includes(stored.rows[0].code_hash), false)
})

test('binds redemption to mTLS device and installation and returns a canonical signed one-time ticket', async (t) => {
  const { pool, service, signer, clock } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'retire',
    actorId: 'admin-1', ipAddress: null })

  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'other-install',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  const ticket = await service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: '127.0.0.1' })

  assert.deepEqual({
    version: ticket.version,
    authorizationId: ticket.authorizationId,
    tenantId: ticket.tenantId,
    deviceId: ticket.deviceId,
    installationId: ticket.installationId,
    scope: ticket.scope,
    issuedAt: ticket.issuedAt,
  }, {
    version: 1,
    authorizationId: issued.authorizationId,
    tenantId: 'tenant-1',
    deviceId: 'device-1',
    installationId: 'install-1',
    scope: 'product_uninstall',
    issuedAt: clock.now.toISOString(),
  })
  assert.equal(ticket.signature.algorithm, 'ed25519')
  assert.equal(ticket.signature.keyId, 'uninstall-key-1')
  assert.equal(await signer.verify(ticket), true)
  assert.equal(uninstallTicketSigningPayload(ticket).toString('utf8').includes(ticket.signature.value), false)
  assert.ok(Date.parse(ticket.expiresAt) <= Date.parse(issued.expiresAt))
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
})

test('cryptographically binds stored authorization fingerprints to the configured tenant', async (t) => {
  const { pool, service, signer } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'retire',
    actorId: 'admin-1', ipAddress: null })
  const otherTenant = new UninstallAuthorizationService({
    pool,
    tenantId: 'tenant-2',
    codeHmacKey: HMAC_KEY,
    ticketSigner: signer,
    now: () => new Date('2026-08-12T00:00:00.000Z'),
  })
  await assert.rejects(otherTenant.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
})

test('allows only one concurrent consume of an authorization', async (t) => {
  const { pool, service } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'retire',
    actorId: 'admin-1', ipAddress: null })
  const results = await Promise.allSettled([
    service.redeem({ deviceId: 'device-1', installationId: 'install-1', code: issued.code, ipAddress: null }),
    service.redeem({ deviceId: 'device-1', installationId: 'install-1', code: issued.code, ipAddress: null }),
  ])
  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1)
  assert.equal(results.filter((result) => result.status === 'rejected').length, 1)
})

test('locks an authorization for fifteen minutes after five failures without auditing secrets', async (t) => {
  const { pool, service, clock } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'retire',
    actorId: 'admin-1', ipAddress: null })
  for (let attempt = 1; attempt <= 4; attempt += 1) {
    await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
      code: '00000000', ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  }
  const fifthError = await service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: '00000000', ipAddress: null }).then(() => null, (error: unknown) => error)
  const afterFifth = (await pool.query(
    'select failed_attempts, locked_until from uninstall_device_authorization_locks where device_id = $1', ['device-1']
  )).rows[0]
  assert.equal(afterFifth.failed_attempts, 5)
  assert.notEqual(afterFifth.locked_until, null)
  assert.match(String(fifthError), /UNINSTALL_AUTHORIZATION_LOCKED/)
  assert.equal(new Date(afterFifth.locked_until).toISOString(), new Date(clock.now.getTime() + 15 * 60_000).toISOString())
  const countsBeforeReplay = await pool.query(`
    select (select count(*)::int from uninstall_authorization_attempts) as attempts,
           (select count(*)::int from audit_log) as audits
  `)
  for (let replay = 0; replay < 3; replay += 1) {
    await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
      code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_LOCKED/)
  }
  const countsAfterReplay = await pool.query(`
    select (select count(*)::int from uninstall_authorization_attempts) as attempts,
           (select count(*)::int from audit_log) as audits
  `)
  assert.deepEqual(countsAfterReplay.rows[0], countsBeforeReplay.rows[0])
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_LOCKED/)
  const audits = await pool.query("select action, details::text as details from audit_log where action like 'uninstall.%'")
  assert.equal(audits.rows.some((row: { action: string }) => row.action === 'uninstall.authorization.lock'), true)
  for (const row of audits.rows as Array<{ details: string }>) {
    assert.equal(row.details.includes(issued.code), false)
    assert.equal(row.details.includes('00000000'), false)
  }
})

test('counts expired authorization attempts toward the device lock', async (t) => {
  const { pool, service, clock } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'expire',
    actorId: 'admin-1', ipAddress: null })
  clock.now = new Date(issued.expiresAt)
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
      code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  }
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_LOCKED/)
})

test('counts used authorization attempts toward the device lock', async (t) => {
  const { pool, service } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'use once',
    actorId: 'admin-1', ipAddress: null })
  await service.redeem({ deviceId: 'device-1', installationId: 'install-1', code: issued.code, ipAddress: null })
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
      code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  }
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_LOCKED/)
})

test('cannot bypass the device lock by issuing a replacement authorization', async (t) => {
  const { pool, service } = await fixture()
  t.after(async () => pool.end())
  await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'first',
    actorId: 'admin-1', ipAddress: null })
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
      code: '00000000', ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  }
  assert.equal((await pool.query(
    'select failed_attempts from uninstall_device_authorization_locks where device_id = $1', ['device-1']
  )).rows[0].failed_attempts, 4)
  const replacement = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'replacement',
    actorId: 'admin-1', ipAddress: null })
  assert.equal((await pool.query(
    'select failed_attempts from uninstall_device_authorization_locks where device_id = $1', ['device-1']
  )).rows[0].failed_attempts, 4)
  const replacementFifthError = await service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: '00000000', ipAddress: null }).then(() => null, (error: unknown) => error)
  const replacementLock = (await pool.query(
    'select failed_attempts, locked_until from uninstall_device_authorization_locks where device_id = $1', ['device-1']
  )).rows[0]
  assert.equal(replacementLock.failed_attempts, 5)
  assert.notEqual(replacementLock.locked_until, null)
  assert.match(String(replacementFifthError), /UNINSTALL_AUTHORIZATION_LOCKED/)
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: replacement.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_LOCKED/)
})

test('atomically counts concurrent failures even when no authorization matches the installation', async (t) => {
  const { pool, service } = await fixture()
  t.after(async () => pool.end())
  const failures = await Promise.allSettled(Array.from({ length: 5 }, async () => service.redeem({
    deviceId: 'device-1', installationId: 'missing-install', code: '00000000', ipAddress: null,
  })))
  assert.equal(failures.filter((result) => result.status === 'rejected').length, 5)
  const lock = (await pool.query(
    'select failed_attempts, locked_until from uninstall_device_authorization_locks where device_id = $1', ['device-1']
  )).rows[0]
  assert.equal(lock.failed_attempts, 5)
  assert.notEqual(lock.locked_until, null)
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'after failures',
    actorId: 'admin-1', ipAddress: null })
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_LOCKED/)
})

test('resets the device failure window after lock expiry and clears failures on success', async (t) => {
  const { pool, service, clock } = await fixture()
  t.after(async () => pool.end())
  await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'lock it',
    actorId: 'admin-1', ipAddress: null })
  for (let attempt = 0; attempt < 5; attempt += 1) {
    await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
      code: '00000000', ipAddress: null }))
  }
  clock.now = new Date(clock.now.getTime() + 15 * 60_000)
  const afterExpiry = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'new window',
    actorId: 'admin-1', ipAddress: null })
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: '00000000', ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  let lock = (await pool.query('select failed_attempts, locked_until from uninstall_device_authorization_locks')).rows[0]
  assert.equal(lock.failed_attempts, 1)
  assert.equal(lock.locked_until, null)
  await service.redeem({ deviceId: 'device-1', installationId: 'install-1', code: afterExpiry.code, ipAddress: null })
  lock = (await pool.query('select failed_attempts, locked_until from uninstall_device_authorization_locks')).rows[0]
  assert.equal(lock.failed_attempts, 0)
  assert.equal(lock.locked_until, null)
})

test('rejects the exact expiry boundary and keeps uninstall authorization system-admin only', async (t) => {
  const { pool, service, clock } = await fixture()
  t.after(async () => pool.end())
  const issued = await service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'retire',
    actorId: 'admin-1', ipAddress: null })
  clock.now = new Date(issued.expiresAt)
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: issued.code, ipAddress: null }), /UNINSTALL_AUTHORIZATION_REJECTED/)
  assert.equal(hasPermission('system_admin', 'uninstall.authorize'), true)
  assert.equal(hasPermission('policy_admin', 'uninstall.authorize'), false)
  assert.equal(hasPermission('auditor', 'uninstall.authorize'), false)
})

test('bounds issue and redeem inputs before touching authorization state', async (t) => {
  const { pool, service } = await fixture()
  t.after(async () => pool.end())
  await assert.rejects(service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: ' ',
    actorId: 'admin-1', ipAddress: null }), /UNINSTALL_REASON_INVALID/)
  await assert.rejects(service.issue({ deviceId: 'device-1', installationId: 'install-1', reason: 'x'.repeat(513),
    actorId: 'admin-1', ipAddress: null }), /UNINSTALL_REASON_INVALID/)
  await assert.rejects(service.redeem({ deviceId: 'device-1', installationId: 'install-1',
    code: '123456789', ipAddress: null }), /UNINSTALL_CODE_INVALID/)
  assert.equal((await pool.query('select count(*)::int as count from uninstall_authorizations')).rows[0].count, 0)
})

test('admin route uses the global write gate and agent route derives device identity from mTLS', async (t) => {
  const calls: Array<Record<string, unknown>> = []
  const service = {
    issue: async (input: Record<string, unknown>) => {
      calls.push(input)
      if (input.reason === 'mismatch') throw new Error('UNINSTALL_INSTALLATION_MISMATCH')
      return { authorizationId: 'auth-1', code: '12345678', expiresAt: '2026-08-12T00:10:00.000Z' }
    },
    redeem: async (input: Record<string, unknown>) => {
      calls.push(input)
      return { ok: true }
    },
  }
  const permissions: string[] = []
  const auth = {
    requireRequestPermission: async (_request: unknown, permission: string) => {
      permissions.push(permission)
      return { user: { id: 'admin-1', role: 'system_admin' } }
    },
  }
  const app = Fastify()
  registerManagementErrorHandler(app)
  registerAdminUninstallRoutes(app, auth as never, service as never)
  registerAgentUninstallRoutes(app, service as never, async () => 'mtls-device')
  t.after(async () => app.close())

  const issued = await app.inject({ method: 'POST', url: '/api/v1/devices/device-1/uninstall-authorizations',
    payload: { installationId: 'install-1', reason: 'retire' } })
  assert.equal(issued.statusCode, 201)
  assert.equal(issued.headers['cache-control'], 'no-store')
  assert.equal(issued.headers.pragma, 'no-cache')
  assert.deepEqual(permissions, ['uninstall.authorize'])
  const redeemed = await app.inject({ method: 'POST', url: '/api/v1/agent/uninstall-authorizations/redeem',
    payload: { installationId: 'install-1', code: '12345678' } })
  assert.equal(redeemed.statusCode, 200)
  assert.equal(calls[1]?.deviceId, 'mtls-device')

  const injected = await app.inject({ method: 'POST', url: '/api/v1/agent/uninstall-authorizations/redeem',
    payload: { deviceId: 'attacker-device', installationId: 'install-1', code: '12345678' } })
  assert.equal(injected.statusCode, 400)
  assert.equal(calls.length, 2)

  const mismatch = await app.inject({ method: 'POST', url: '/api/v1/devices/device-1/uninstall-authorizations',
    payload: { installationId: 'install-1', reason: 'mismatch' } })
  assert.equal(mismatch.statusCode, 409)
  assert.deepEqual(mismatch.json(), { error: 'UNINSTALL_INSTALLATION_MISMATCH' })
})
