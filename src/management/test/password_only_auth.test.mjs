import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import cookie from '@fastify/cookie'
import Fastify from 'fastify'
import { AdminAuthService } from '../src/auth/admin_auth_service.ts'
import { ensureBootstrapAdmin } from '../src/auth/bootstrap_admin.ts'
import { hashPassword } from '../src/auth/passwords.ts'
import { runMigrations } from '../src/database.ts'
import { newPostgresTestDb } from './pg_mem.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'
import { registerAdminAuthRoutes } from '../src/routes/admin_auth.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')

async function fixture() {
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const service = await AdminAuthService.create({ pool, masterKey: Buffer.alloc(32, 19), secureCookies: true })
  const app = Fastify({ logger: false })
  registerManagementErrorHandler(app)
  await app.register(cookie)
  registerAdminAuthRoutes(app, service)
  await app.ready()
  return { app, pool }
}

test('bootstrap admin requires only password replacement', async (t) => {
  const { app, pool } = await fixture()
  t.after(async () => { await app.close(); await pool.end() })
  await ensureBootstrapAdmin({
    async connect() {
      const client = await pool.connect()
      return {
        query(sql, values) {
          if (sql === 'lock table admin_users in share row exclusive mode') {
            return Promise.resolve({ rows: [], rowCount: 0 })
          }
          return client.query(sql, values)
        },
        release(error) { client.release(error) },
      }
    },
  })
  const stored = await pool.query(`select username, must_change_password, must_enroll_totp,
    totp_secret_ciphertext from admin_users where username = 'admin'`)
  assert.deepEqual(stored.rows[0], {
    username: 'admin', must_change_password: true, must_enroll_totp: false, totp_secret_ciphertext: null,
  })
  const login = await app.inject({ method: 'POST', url: '/api/v1/auth/login',
    payload: { username: 'admin', password: 'admin123' } })
  assert.equal(login.statusCode, 200)
  assert.deepEqual(login.json().bootstrap, { mustChangePassword: true, mustEnrollTotp: false })
})

test('all accounts authenticate by password and ignore an optional totp field', async (t) => {
  const { app, pool } = await fixture()
  t.after(async () => { await app.close(); await pool.end() })
  await pool.query(`insert into admin_users(
    id, username, password_hash, totp_secret_ciphertext, role, must_enroll_totp
  ) values($1, $2, $3, $4, 'auditor', false)`, [
    'password-user', 'auditor', await hashPassword('Correct Horse Battery 2026!'), 'legacy-encrypted-secret',
  ])
  for (const payload of [
    { username: 'auditor', password: 'Correct Horse Battery 2026!' },
    { username: 'auditor', password: 'Correct Horse Battery 2026!', totp: 'not-a-token' },
  ]) {
    const response = await app.inject({ method: 'POST', url: '/api/v1/auth/login', payload })
    assert.equal(response.statusCode, 200)
    assert.deepEqual(response.json().bootstrap, { mustChangePassword: false, mustEnrollTotp: false })
  }
})

test('legacy totp enrollment endpoints are stable disabled APIs', async (t) => {
  const { app, pool } = await fixture()
  t.after(async () => { await app.close(); await pool.end() })
  for (const request of [
    { method: 'POST', url: '/api/v1/auth/bootstrap/totp/start' },
    { method: 'POST', url: '/api/v1/auth/bootstrap/totp/confirm', payload: { token: '123456' } },
  ]) {
    const response = await app.inject(request)
    assert.equal(response.statusCode, 410)
    assert.deepEqual(response.json(), { error: 'AUTH_TOTP_DISABLED' })
  }
})

test('004 migration removes historic totp enrollment state idempotently', async (t) => {
  const { app, pool } = await fixture()
  t.after(async () => { await app.close(); await pool.end() })
  await pool.query(`insert into admin_users(
    id, username, password_hash, totp_secret_ciphertext, role, must_enroll_totp
  ) values($1, $2, $3, $4, 'system_admin', true)`, [
    'legacy-user', 'legacy', await hashPassword('Legacy administrator password 2026!'), 'legacy-secret',
  ])
  await pool.query(`insert into admin_sessions(
    id, user_id, token_hash, csrf_hash, expires_at, bootstrap_only
  ) values('legacy-session', 'legacy-user', 'legacy-token', 'legacy-csrf', now() + interval '1 hour', true)`)
  const migration = await readFile(join(migrationDirectory, '004_disable_totp.sql'), 'utf8')
  await pool.query(migration)
  await pool.query(migration)
  const result = await pool.query(`select totp_secret_ciphertext, must_enroll_totp
    from admin_users where id = 'legacy-user'`)
  assert.deepEqual(result.rows[0], { totp_secret_ciphertext: null, must_enroll_totp: false })
  const sessions = await pool.query(`select count(*)::int as count from admin_sessions
    where user_id = 'legacy-user'`)
  assert.equal(sessions.rows[0].count, 0)
})
