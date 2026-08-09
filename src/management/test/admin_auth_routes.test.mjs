import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import cookie from '@fastify/cookie'
import Fastify from 'fastify'
import { newDb } from 'pg-mem'

import { AdminAuthService } from '../src/auth/admin_auth_service.ts'
import { hashPassword } from '../src/auth/passwords.ts'
import { createTotpToken, encryptTotpSecret, generateTotpSecret } from '../src/auth/totp.ts'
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
