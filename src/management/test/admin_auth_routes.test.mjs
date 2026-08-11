import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import cookie from '@fastify/cookie'
import Fastify from 'fastify'
import { newDb } from 'pg-mem'

import { AdminAuthService } from '../src/auth/admin_auth_service.ts'
import { hashBootstrapPassword, hashPassword } from '../src/auth/passwords.ts'
import { createSessionCredentials } from '../src/auth/sessions.ts'
import { createTotpToken, decryptTotpSecret, encryptTotpSecret, generateTotpSecret } from '../src/auth/totp.ts'
import { runMigrations } from '../src/database.ts'
import { registerAdminAuthRoutes } from '../src/routes/admin_auth.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')

async function fixture() {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const masterKey = Buffer.alloc(32, 11)
  const secret = generateTotpSecret()
  await pool.query(`
    insert into admin_users(id, username, password_hash, totp_secret_ciphertext, role)
    values($1, $2, $3, $4, $5)
  `, ['admin-1', 'auditor', await hashPassword('Correct Horse Battery 2026!'),
    encryptTotpSecret(secret, masterKey), 'auditor'])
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
  return { app, pool, secret }
}

function sessionCookie(response) {
  const header = response.headers['set-cookie']
  assert.equal(typeof header, 'string')
  return header.split(';', 1)[0]
}

const bootstrapMasterKey = Buffer.alloc(32, 23)

async function bootstrapFixture(options = {}) {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  await pool.query(`
    insert into admin_users(id, username, password_hash, role, must_change_password, must_enroll_totp)
    values($1, 'admin', $2, 'system_admin', true, true)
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

async function totpTokenWithVerificationMargin(secret) {
  const periodMs = 30_000
  const remainingMs = periodMs - (Date.now() % periodMs)
  if (remainingMs < 5_000) await new Promise((resolve) => setTimeout(resolve, remainingMs + 100))
  return createTotpToken(secret)
}

test('login requires password and TOTP and creates a secure opaque session', async () => {
  const { app, pool, secret } = await fixture()
  const invalid = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: { username: 'auditor', password: 'Correct Horse Battery 2026!', totp: '000000' },
  })
  assert.equal(invalid.statusCode, 401)
  const login = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: { username: 'auditor', password: 'Correct Horse Battery 2026!', totp: await createTotpToken(secret) },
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
  const { app, pool, secret } = await fixture()
  const login = await app.inject({
    method: 'POST',
    url: '/api/v1/auth/login',
    payload: { username: 'auditor', password: 'Correct Horse Battery 2026!', totp: await createTotpToken(secret) },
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

test('TOTP confirmation preserves its original transaction error when rollback also fails', async () => {
  const originalError = new Error('TOTP_UPDATE_FAILURE')
  const rollbackError = new Error('TOTP_ROLLBACK_FAILURE')
  const releases = []
  const credentials = createSessionCredentials()
  const secret = generateTotpSecret()
  const client = {
    async query(sql) {
      if (/update admin_users set totp_secret_ciphertext/iu.test(sql)) throw originalError
      if (sql === 'rollback') throw rollbackError
      return { rows: [], rowCount: 1 }
    },
    release(error) { releases.push(error) },
  }
  const pool = {
    async query() {
      return { rows: [{ session_id: 'fault-totp-session', csrf_hash: credentials.csrfTokenHash,
        expires_at: new Date(Date.now() + 60_000), user_id: 'fault-totp-user', username: 'admin',
        role: 'system_admin', must_change_password: false, must_enroll_totp: true, bootstrap_only: true }],
      rowCount: 1 }
    },
    async connect() { return client },
  }
  const service = await AdminAuthService.create({ pool, masterKey: bootstrapMasterKey, secureCookies: true })
  service.pendingTotp.set('fault-totp-session', { userId: 'fault-totp-user',
    secretCiphertext: encryptTotpSecret(secret, bootstrapMasterKey), expiresAtMs: Date.now() + 60_000 })
  const request = { cookies: { ps_session: credentials.sessionToken },
    headers: { 'x-csrf-token': credentials.csrfToken } }
  const token = await createTotpToken(secret)
  await assert.rejects(() => service.confirmTotpEnrollment(request, token),
    (error) => error === originalError)
  assert.deepEqual(releases, [rollbackError])
})

describe('bootstrap authentication flow', () => {
  test('fresh login omits TOTP and cannot use management permissions', async () => {
    const { app, pool } = await bootstrapFixture()
    const session = await bootstrapLogin(app)
    assert.deepEqual(session.response.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: true })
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
    assert.deepEqual(me.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: true })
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
    const session = await bootstrapLogin(app)
    const missingCsrf = await app.inject({ method: 'GET', url: '/api/v1/auth/bootstrap/status',
      headers: { cookie: session.cookie } })
    assert.equal(missingCsrf.statusCode, 403)
    const status = await app.inject({ method: 'GET', url: '/api/v1/auth/bootstrap/status',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
    assert.deepEqual(status.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: true })
    const early = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
    assert.equal(early.statusCode, 409)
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
    const stored = await pool.query('select must_change_password, must_enroll_totp from admin_users where id = $1',
      ['bootstrap-admin'])
    assert.deepEqual(stored.rows[0], { must_change_password: false, must_enroll_totp: true })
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

  test('TOTP enrollment is encrypted, session-bound, and revokes all sessions on confirmation', async () => {
    const { app, pool } = await bootstrapFixture()
    const primary = await bootstrapLogin(app)
    const newPassword = 'A compliant replacement 2026!'
    await changeBootstrapPassword(app, primary, newPassword)
    const secondary = await bootstrapLogin(app, newPassword)
    const started = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: primary.cookie, 'x-csrf-token': primary.csrf } })
    assert.equal(started.statusCode, 200)
    const { secret, otpauthUri } = started.json()
    assert.match(secret, /^[A-Z2-7]{26,256}$/u)
    const uri = new URL(otpauthUri)
    assert.equal(uri.protocol, 'otpauth:')
    assert.equal(uri.hostname, 'totp')
    assert.equal(uri.searchParams.get('secret'), secret)
    assert.equal(uri.searchParams.get('issuer'), 'PersonalSafer')
    const before = await pool.query('select totp_secret_ciphertext from admin_users where id = $1',
      ['bootstrap-admin'])
    assert.equal(before.rows[0]?.totp_secret_ciphertext, null)
    const audit = await pool.query('select details from audit_log')
    assert.equal(JSON.stringify(audit.rows).includes(secret), false)
    assert.equal(JSON.stringify(audit.rows).includes(otpauthUri), false)

    const exactToken = await createTotpToken(secret)
    const crossSession = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/confirm',
      headers: { cookie: secondary.cookie, 'x-csrf-token': secondary.csrf }, payload: { token: exactToken } })
    assert.equal(crossSession.statusCode, 409)
    assert.deepEqual(crossSession.json(), { error: 'AUTH_TOTP_ENROLLMENT_NOT_STARTED' })
    let wrongToken = await createTotpToken(generateTotpSecret())
    while (wrongToken === exactToken) wrongToken = await createTotpToken(generateTotpSecret())
    const wrong = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/confirm',
      headers: { cookie: primary.cookie, 'x-csrf-token': primary.csrf }, payload: { token: wrongToken } })
    assert.equal(wrong.statusCode, 401)
    const confirmed = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/confirm',
      headers: { cookie: primary.cookie, 'x-csrf-token': primary.csrf }, payload: { token: exactToken } })
    assert.equal(confirmed.statusCode, 204)
    const stored = await pool.query(
      'select totp_secret_ciphertext, must_change_password, must_enroll_totp from admin_users where id = $1',
      ['bootstrap-admin'])
    assert.equal(decryptTotpSecret(stored.rows[0].totp_secret_ciphertext, bootstrapMasterKey), secret)
    assert.equal(stored.rows[0].must_change_password, false)
    assert.equal(stored.rows[0].must_enroll_totp, false)
    for (const session of [primary, secondary]) {
      const revoked = await app.inject({ method: 'GET', url: '/api/v1/auth/me',
        headers: { cookie: session.cookie } })
      assert.equal(revoked.statusCode, 401)
    }
    for (const totp of [undefined, wrongToken]) {
      const payload = { username: 'admin', password: newPassword, ...(totp ? { totp } : {}) }
      const rejected = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload })
      assert.equal(rejected.statusCode, 401)
    }
    const normal = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
      payload: { username: 'admin', password: newPassword, totp: await totpTokenWithVerificationMargin(secret) } })
    assert.equal(normal.statusCode, 200)
    assert.deepEqual(normal.json().bootstrap, { mustChangePassword: false, mustEnrollTotp: false })
    const normalStored = await pool.query('select bootstrap_only from admin_sessions where user_id = $1',
      ['bootstrap-admin'])
    assert.equal(normalStored.rows[0]?.bootstrap_only, false)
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

  test('pending TOTP state is bounded and releases capacity on logout and expiry', async () => {
    let nowMs = Date.parse('2026-08-11T12:00:00.000Z')
    const { app, pool } = await bootstrapFixture({ now: () => new Date(nowMs) })
    const primary = await bootstrapLogin(app)
    await changeBootstrapPassword(app, primary, 'A compliant replacement 2026!')
    const sessions = []
    let overflow
    for (let index = 0; index < 300; index += 1) {
      const credentials = createSessionCredentials()
      await pool.query(`
        insert into admin_sessions(id, user_id, token_hash, csrf_hash, expires_at, bootstrap_only)
        values($1, 'bootstrap-admin', $2, $3, $4, true)
      `, [`capacity-${index}`, credentials.sessionTokenHash, credentials.csrfTokenHash,
        new Date(nowMs + 60 * 60 * 1000).toISOString()])
      const session = { cookie: `ps_session=${credentials.sessionToken}`, csrf: credentials.csrfToken }
      const started = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
        headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
      if (started.statusCode === 409) {
        overflow = session
        break
      }
      assert.equal(started.statusCode, 200)
      sessions.push(session)
    }
    assert.equal(sessions.length, 256)
    assert.ok(overflow)
    const logout = await app.inject({ method: 'POST', url: '/api/v1/auth/logout',
      headers: { cookie: sessions[0].cookie, 'x-csrf-token': sessions[0].csrf } })
    assert.equal(logout.statusCode, 204)
    const afterLogout = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: overflow.cookie, 'x-csrf-token': overflow.csrf } })
    assert.equal(afterLogout.statusCode, 200)

    const extraCredentials = createSessionCredentials()
    await pool.query(`
      insert into admin_sessions(id, user_id, token_hash, csrf_hash, expires_at, bootstrap_only)
      values('capacity-expiry', 'bootstrap-admin', $1, $2, $3, true)
    `, [extraCredentials.sessionTokenHash, extraCredentials.csrfTokenHash,
      new Date(nowMs + 60 * 60 * 1000).toISOString()])
    const extra = { cookie: `ps_session=${extraCredentials.sessionToken}`, csrf: extraCredentials.csrfToken }
    const full = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: extra.cookie, 'x-csrf-token': extra.csrf } })
    assert.equal(full.statusCode, 409)
    nowMs += 11 * 60 * 1000
    const afterExpiry = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: extra.cookie, 'x-csrf-token': extra.csrf } })
    assert.equal(afterExpiry.statusCode, 200)
    await app.close()
    await pool.end()
  })

  test('concurrent confirmations install exactly one pending secret', async () => {
    const { app, pool } = await bootstrapFixture()
    const first = await bootstrapLogin(app)
    const newPassword = 'A concurrent replacement 2026!'
    await changeBootstrapPassword(app, first, newPassword)
    const second = await bootstrapLogin(app, newPassword)
    const sessions = [first, second]
    const secrets = await Promise.all(sessions.map(async (session) => {
      const response = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
        headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
      assert.equal(response.statusCode, 200)
      return response.json().secret
    }))
    const tokens = await Promise.all(secrets.map((secret) => createTotpToken(secret)))
    const confirmations = await Promise.all(sessions.map((session, index) => app.inject({
      method: 'POST', url: '/api/v1/auth/bootstrap/totp/confirm',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf }, payload: { token: tokens[index] },
    })))
    const winner = confirmations.findIndex((response) => response.statusCode === 204)
    assert.notEqual(winner, -1)
    assert.equal(confirmations.filter((response) => response.statusCode === 204).length, 1)
    assert.ok(confirmations.every((response) => [204, 401, 409].includes(response.statusCode)))
    const stored = await pool.query('select totp_secret_ciphertext from admin_users where id = $1',
      ['bootstrap-admin'])
    assert.equal(decryptTotpSecret(stored.rows[0].totp_secret_ciphertext, bootstrapMasterKey), secrets[winner])
    const remaining = await pool.query('select id from admin_sessions where user_id = $1', ['bootstrap-admin'])
    assert.equal(remaining.rowCount, 0)
    await app.close()
    await pool.end()
  })

  test('pending enrollment is cleared when the auth service restarts', async () => {
    const { app, pool } = await bootstrapFixture()
    const session = await bootstrapLogin(app)
    await changeBootstrapPassword(app, session, 'A restart replacement 2026!')
    const started = await app.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/start',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf } })
    assert.equal(started.statusCode, 200)
    await app.close()

    const restartedService = await AdminAuthService.create({ pool, masterKey: bootstrapMasterKey,
      secureCookies: true })
    const restartedApp = Fastify({ logger: false })
    registerManagementErrorHandler(restartedApp)
    await restartedApp.register(cookie)
    registerAdminAuthRoutes(restartedApp, restartedService)
    await restartedApp.ready()
    const confirm = await restartedApp.inject({ method: 'POST', url: '/api/v1/auth/bootstrap/totp/confirm',
      headers: { cookie: session.cookie, 'x-csrf-token': session.csrf },
      payload: { token: await createTotpToken(started.json().secret) } })
    assert.equal(confirm.statusCode, 409)
    assert.deepEqual(confirm.json(), { error: 'AUTH_TOTP_ENROLLMENT_NOT_STARTED' })
    await restartedApp.close()
    await pool.end()
  })
})
