import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import cookie from '@fastify/cookie'
import Fastify from 'fastify'
import { AdminAuthService } from '../src/auth/admin_auth_service.ts'
import { hashBootstrapPassword, hashPassword } from '../src/auth/passwords.ts'
import { createSessionCredentials } from '../src/auth/sessions.ts'
import { runMigrations } from '../src/database.ts'
import { newPostgresTestDb } from './pg_mem.ts'
import { registerAdminAuthRoutes } from '../src/routes/admin_auth.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')

async function fixture() {
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const masterKey = Buffer.alloc(32, 11)
  await pool.query(`
    insert into admin_users(id, username, password_hash, role)
    values($1, $2, $3, $4)
  `, ['admin-1', 'auditor', await hashPassword('Correct Horse Battery 2026!'), 'auditor'])
  const service = await AdminAuthService.create({ pool, masterKey, secureCookies: true })
  const app = Fastify({ logger: false })
  registerManagementErrorHandler(app)
  await app.register(cookie)
  registerAdminAuthRoutes(app, service)
  app.post('/api/v1/test/policy-publish', async (request, reply) => {
    await service.requireRequestPermission(request, 'policy.publish')
    return reply.code(204).send()
  })
  await app.ready()
  return { app, pool }
}

function sessionCookie(response) {
  const header = response.headers['set-cookie']
  assert.equal(typeof header, 'string')
  return header.split(';', 1)[0]
}

const bootstrapMasterKey = Buffer.alloc(32, 23)

async function bootstrapFixture(options = {}) {
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  await pool.query(`
    insert into admin_users(id, username, password_hash, role, must_change_password, must_enroll_totp)
    values($1, 'admin', $2, 'system_admin', true, false)
  `, ['bootstrap-admin', await hashBootstrapPassword('admin123')])
  const service = await AdminAuthService.create({ pool, masterKey: bootstrapMasterKey,
    secureCookies: true, ...options })
  const app = Fastify({ logger: false })
  registerManagementErrorHandler(app)
  await app.register(cookie)
  registerAdminAuthRoutes(app, service)
  app.get('/api/v1/devices', async (request) => {
    await service.requireReadPermission(request, 'device.read')
    return { items: [] }
  })
  app.post('/api/v1/test/write', async (request, reply) => {
    await service.requireRequestPermission(request, 'device.manage')
    return reply.code(204).send()
  })
  await app.ready()
  return { app, pool }
}

async function bootstrapLogin(app, password = 'admin123') {
  const response = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
    payload: { username: 'admin', password } })
  assert.equal(response.statusCode, 200)
  return { cookie: sessionCookie(response), csrf: response.json().csrfToken, response }
}

async function changeBootstrapPassword(app, session, newPassword) {
  const response = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/password',
    headers: { cookie: session.cookie, 'x-csrf-token': session.csrf },
    payload: { currentPassword: 'admin123', newPassword } })
  assert.equal(response.statusCode, 200)
}

test('login requires a password and creates a secure opaque session', async () => {
  const { app, pool } = await fixture()
  const login = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: { username: 'auditor', password: 'Correct Horse Battery 2026!', totp: 'ignored-legacy-value' },
  })
  assert.equal(login.statusCode, 200)
  assert.match(login.headers['set-cookie'], /HttpOnly/iu)
  assert.match(login.headers['set-cookie'], /SameSite=Strict/iu)
  assert.match(login.headers['set-cookie'], /Secure/iu)
  const body = login.json()
  assert.equal(body.user.role, 'auditor')
  assert.equal(typeof body.csrfToken, 'string')
  assert.equal(body.sessionToken, undefined)
  const me = await app.inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: sessionCookie(login) } })
  assert.equal(me.statusCode, 200)
  assert.equal(typeof me.json().csrfToken, 'string')
  assert.notEqual(me.json().csrfToken, body.csrfToken)
  await app.close()
  await pool.end()
})

test('session-bound CSRF protects writes and auditors cannot publish policy', async () => {
  const { app, pool } = await fixture()
  const login = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: { username: 'auditor', password: 'Correct Horse Battery 2026!' },
  })
  const cookieHeader = sessionCookie(login)
  const csrfToken = login.json().csrfToken
  const missingCsrf = await app.inject({ method: 'POST', url: '/api/v1/test/policy-publish', headers: { cookie: cookieHeader } })
  assert.equal(missingCsrf.statusCode, 403)
  const forbidden = await app.inject({
    method: 'POST',
    url: '/api/v1/test/policy-publish',
    headers: { cookie: cookieHeader, 'x-csrf-token': csrfToken },
  })
  assert.equal(forbidden.statusCode, 403)
  const logout = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/logout',
    headers: { cookie: cookieHeader, 'x-csrf-token': csrfToken },
  })
  assert.equal(logout.statusCode, 204)
  const afterLogout = await app.inject({ method: 'GET', url: '/api/v1/auth/me', headers: { cookie: cookieHeader } })
  assert.equal(afterLogout.statusCode, 401)
  await app.close()
  await pool.end()
})

test('auth transactions preserve the original error and discard a client after rollback failure', async () => {
  const authModule = await import('../src/auth/admin_auth_service.ts')
  assert.equal(typeof authModule.runAdminAuthTransaction, 'function')
  const originalError = new Error('ORIGINAL_TRANSACTION_FAILURE')
  const rollbackError = new Error('ROLLBACK_FAILURE')
  const calls = []
  const releases = []
  const client = {
    async query(sql) {
      calls.push(sql)
      if (sql === 'rollback') throw rollbackError
      return { rows: [], rowCount: null }
    },
    release(error) {
      releases.push(error)
    },
  }
  await assert.rejects(() => authModule.runAdminAuthTransaction({
    async connect() { return client },
  }, async () => { throw originalError }), (error) => error === originalError)
  assert.deepEqual(calls, ['begin', 'rollback'])
  assert.deepEqual(releases, [rollbackError])
})

test('login preserves its original transaction error when rollback also fails', async () => {
  const originalError = new Error('SESSION_INSERT_FAILURE')
  const rollbackError = new Error('LOGIN_ROLLBACK_FAILURE')
  const releases = []
  const user = {
    id: 'fault-login-user', username: 'admin', password_hash: await hashBootstrapPassword('admin123'),
    totp_secret_ciphertext: null, role: 'system_admin', status: 'active', failed_login_count: 0,
    locked_until: null, must_change_password: true, must_enroll_totp: true,
  }
  const client = {
    async query(sql) {
      if (/insert into admin_sessions/iu.test(sql)) throw originalError
      if (sql === 'rollback') throw rollbackError
      return { rows: [], rowCount: 1 }
    },
    release(error) { releases.push(error) },
  }
  const pool = {
    async query() { return { rows: [user], rowCount: 1 } },
    async connect() { return client },
  }
  const service = await AdminAuthService.create({ pool, masterKey: bootstrapMasterKey, secureCookies: true })
  await assert.rejects(() => service.login({ username: 'admin', password: 'admin123', ipAddress: null }),
    (error) => error === originalError)
  assert.deepEqual(releases, [rollbackError])
})

describe('bootstrap authentication flow', () => {
  test('fresh login omits TOTP and cannot use management permissions', async () => {
    const { app, pool } = await bootstrapFixture()
    const session = await bootstrapLogin(app)
    assert.deepEqual(session.response.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: false })
    const stored = await pool.query('select bootstrap_only from admin_sessions where user_id = $1',
      ['bootstrap-admin'])
    assert.equal(stored.rows[0]?.bootstrap_only, true)
    const read = await app.inject({ method: 'GET', url: '/api/v1/devices',
      headers: { cookie: session.cookie } })
    assert.equal(read.statusCode, 428)
    assert.deepEqual(read.json(), { error: 'AUTH_BOOTSTRAP_REQUIRED' })
    const write = await app.inject({ method: 'POST', url: '/api/v1/test/write',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
    assert.equal(write.statusCode, 428)
    const me = await app.inject({ method: 'GET', url: '/api/v1/auth/me',
      headers: { cookie: session.cookie } })
    assert.deepEqual(me.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: false })
    await app.close()
    await pool.end()
  })

  test('bootstrap-only session fails closed if user flags change without revocation', async () => {
    const { app, pool } = await bootstrapFixture()
    const session = await bootstrapLogin(app)
    await pool.query(`update admin_users set must_change_password = false, must_enroll_totp = false where id = $1`,
      ['bootstrap-admin'])
    const read = await app.inject({ method: 'GET', url: '/api/v1/devices',
      headers: { cookie: session.cookie } })
    assert.equal(read.statusCode, 428)
    await app.close()
    await pool.end()
  })

  test('password change enforces CSRF, sequence, current password, and password policy', async () => {
    const { app, pool } = await bootstrapFixture()
    await pool.query(`update admin_users set totp_secret_ciphertext = 'legacy-secret',
      must_enroll_totp = true where id = 'bootstrap-admin'`)
    const session = await bootstrapLogin(app)
    const missingCsrf = await app.inject({ method: 'GET', url: '/api/v1/auth/bootstrap/status',
      headers: { cookie: session.cookie } })
    assert.equal(missingCsrf.statusCode, 403)
    const status = await app.inject({ method: 'GET', url: '/api/v1/auth/bootstrap/status',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
    assert.deepEqual(status.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: false })
    const early = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
    assert.equal(early.statusCode, 410)
    const wrong = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/password',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf },
      payload: { currentPassword: 'wrong-current', newPassword: 'A compliant replacement 2026!' } })
    assert.equal(wrong.statusCode, 401)
    for (const newPassword of ['admin123', 'too-short']) {
      const rejected = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/password',
        headers: { cookie: session.cookie, 'x-csrf-token': session.csrf },
        payload: { currentPassword: 'admin123', newPassword } })
      assert.equal(rejected.statusCode, 400)
    }
    await changeBootstrapPassword(app, session, 'A compliant replacement 2026!')
    const stored = await pool.query(`select must_change_password, must_enroll_totp, totp_secret_ciphertext
      from admin_users where id = $1`,
      ['bootstrap-admin'])
    assert.deepEqual(stored.rows[0], {
      must_change_password: false, must_enroll_totp: false, totp_secret_ciphertext: null,
    })
    await app.close()
    await pool.end()
  })

  test('password-only bootstrap completion revokes every user session', async () => {
    const { app, pool } = await bootstrapFixture()
    await pool.query(`update admin_users set must_enroll_totp = false where id = 'bootstrap-admin'`)
    const first = await bootstrapLogin(app)
    const second = await bootstrapLogin(app)
    const changed = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/password',
      headers: { cookie: first.cookie, 'x-csrf-token': first.csrf },
      payload: { currentPassword: 'admin123', newPassword: 'A password-only replacement 2026!' } })
    assert.equal(changed.statusCode, 200)
    assert.deepEqual(changed.json().bootstrap, { mustChangePassword: false, mustEnrollTotp: false })
    for (const session of [first, second]) {
      const revoked = await app.inject({ method: 'GET', url: '/api/v1/auth/me',
        headers: { cookie: session.cookie } })
      assert.equal(revoked.statusCode, 401)
    }
    const remaining = await pool.query('select id from admin_sessions where user_id = $1', ['bootstrap-admin'])
    assert.equal(remaining.rowCount, 0)
    await app.close()
    await pool.end()
  })

  test('missing TOTP has no username or password response oracle', async () => {
    const { app, pool } = await bootstrapFixture()
    for (const payload of [
      { username: 'missing-admin', password: 'admin123' },
      { username: 'admin', password: 'the-wrong-password' },
      { username: 'missing-admin', password: 'admin123', totp: '' },
    ]) {
      const response = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload })
      assert.equal(response.statusCode, 401)
      assert.deepEqual(response.json(), { error: 'AUTH_INVALID_CREDENTIALS' })
    }
    await app.close()
    await pool.end()
  })

  test('disabled and locked bootstrap accounts preserve login behavior', async () => {
    const { app, pool } = await bootstrapFixture()
    await pool.query("update admin_users set status = 'disabled' where id = 'bootstrap-admin'")
    const disabled = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'admin123' } })
    assert.equal(disabled.statusCode, 401)
    await pool.query(`update admin_users set status = 'active', failed_login_count = 0, locked_until = null
      where id = 'bootstrap-admin'`)
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const failed = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
        payload: { username: 'admin', password: 'wrong-password' } })
      assert.equal(failed.statusCode, 401)
    }
    const locked = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'admin123' } })
    assert.equal(locked.statusCode, 423)
    assert.deepEqual(locked.json(), { error: 'AUTH_ACCOUNT_LOCKED' })
    await app.close()
    await pool.end()
  })

  test('concurrent bad logins atomically reach the lockout threshold', async () => {
    const { app, pool } = await bootstrapFixture()
    const attempts = await Promise.all(Array.from({ length: 5 }, () => app.inject({
      method: 'POST', url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'wrong-password' },
    })))
    assert.ok(attempts.every((response) => response.statusCode === 401))
    const stored = await pool.query('select failed_login_count, status, locked_until from admin_users where id = $1',
      ['bootstrap-admin'])
    assert.equal(stored.rows[0].failed_login_count, 5)
    assert.equal(stored.rows[0].status, 'locked')
    assert.ok(stored.rows[0].locked_until)
    const locked = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'admin123' } })
    assert.equal(locked.statusCode, 423)
    await app.close()
    await pool.end()
  })

  test('failed login accounting never changes disabled status to locked', async () => {
    const { app, pool } = await bootstrapFixture()
    await pool.query(`update admin_users set status = 'disabled', failed_login_count = 4
      where id = 'bootstrap-admin'`)
    const failed = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
      payload: { username: 'admin', password: 'admin123' } })
    assert.equal(failed.statusCode, 401)
    const stored = await pool.query('select failed_login_count, status from admin_users where id = $1',
      ['bootstrap-admin'])
    assert.equal(stored.rows[0].failed_login_count, 5)
    assert.equal(stored.rows[0].status, 'disabled')
    await app.close()
    await pool.end()
  })

})
