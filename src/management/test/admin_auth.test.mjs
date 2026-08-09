import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { newDb } from 'pg-mem'

import { AuditRepository } from '../src/audit.ts'
import { hasPermission, requirePermission } from '../src/auth/authorization.ts'
import { hashPassword, verifyPassword } from '../src/auth/passwords.ts'
import { createSessionCredentials, hashOpaqueToken } from '../src/auth/sessions.ts'
import {
  createTotpToken,
  decryptTotpSecret,
  encryptTotpSecret,
  generateTotpSecret,
  verifyTotpToken,
} from '../src/auth/totp.ts'
import { runMigrations } from '../src/database.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')

test('passwords use Argon2id and reject incorrect credentials', async () => {
  const encoded = await hashPassword('Correct Horse Battery 2026!')
  assert.match(encoded, /^\$argon2id\$/u)
  assert.equal(await verifyPassword(encoded, 'Correct Horse Battery 2026!'), true)
  assert.equal(await verifyPassword(encoded, 'incorrect password'), false)
  await assert.rejects(() => hashPassword('short'), /PASSWORD_LENGTH_INVALID/)
})

test('TOTP secrets are encrypted with authenticated encryption', async () => {
  const masterKey = Buffer.alloc(32, 9)
  const secret = generateTotpSecret()
  const ciphertext = encryptTotpSecret(secret, masterKey)
  assert.notEqual(ciphertext, secret)
  assert.equal(decryptTotpSecret(ciphertext, masterKey), secret)
  const token = await createTotpToken(secret)
  assert.equal(await verifyTotpToken(secret, token), true)
  assert.equal(await verifyTotpToken(secret, '000000'), false)
  assert.throws(() => decryptTotpSecret(ciphertext.slice(0, -2) + 'AA', masterKey), /TOTP_SECRET_DECRYPT_FAILED/)
})

test('sessions expose opaque credentials and store only hashes', () => {
  const session = createSessionCredentials()
  assert.equal(session.sessionToken.length >= 43, true)
  assert.equal(session.csrfToken.length >= 43, true)
  assert.equal(session.sessionTokenHash, hashOpaqueToken(session.sessionToken))
  assert.equal(session.csrfTokenHash, hashOpaqueToken(session.csrfToken))
  assert.notEqual(session.sessionTokenHash, session.sessionToken)
})

test('fixed roles deny policy publication and response actions to auditors', () => {
  assert.equal(hasPermission('auditor', 'policy.read'), true)
  assert.equal(hasPermission('auditor', 'policy.publish'), false)
  assert.equal(hasPermission('policy_admin', 'task.quick_scan'), true)
  assert.equal(hasPermission('policy_admin', 'task.process_terminate'), false)
  assert.equal(hasPermission('system_admin', 'task.process_terminate'), true)
  assert.throws(() => requirePermission('auditor', 'policy.publish'), /AUTH_FORBIDDEN/)
})

test('audit records are append-only and bounded', async () => {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const audit = new AuditRepository(pool)
  const id = await audit.append({
    actorId: null,
    action: 'policy.publish',
    targetType: 'policy',
    targetId: 'policy-1',
    outcome: 'success',
    details: { generation: 7 },
    ipAddress: '127.0.0.1',
  })
  assert.equal(typeof id, 'number')
  const rows = await pool.query('select action, details from audit_log')
  assert.equal(rows.rowCount, 1)
  assert.equal(rows.rows[0].action, 'policy.publish')
  await assert.rejects(() => audit.append({
    actorId: null,
    action: 'x'.repeat(129),
    targetType: 'policy',
    targetId: null,
    outcome: 'failed',
    details: {},
    ipAddress: null,
  }), /AUDIT_ACTION_INVALID/)
  await pool.end()
})
