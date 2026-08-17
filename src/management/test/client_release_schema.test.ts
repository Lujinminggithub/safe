import assert from 'node:assert/strict'
import { hkdfSync } from 'node:crypto'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { runMigrations } from '../src/database.ts'
import {
  deriveEnrollmentTokenHmacKey,
  enrollmentTokenFingerprint,
} from '../src/enrollment/enrollment_token_key.ts'
import { newPostgresTestDb } from './pg_mem.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')
const HASH_A = 'a'.repeat(64)
const HASH_B = 'b'.repeat(64)
const HASH_C = 'c'.repeat(64)

async function createDatabase() {
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  return pool
}

function releaseValues(id: string, version: string, executableSha256 = HASH_A, sidecarSha256 = HASH_B,
    tenantId = 'tenant-a') {
  return [id, tenantId, version, 'PersonalSafer.exe', executableSha256, 1024, `releases/${id}/client.exe`,
    'PersonalSafer.psup', sidecarSha256, 512, `releases/${id}/client.psup`, HASH_C, '{}', 'draft']
}

async function insertRelease(pool: { query: (sql: string, values?: unknown[]) => Promise<unknown> },
    values: unknown[]): Promise<void> {
  await pool.query(`
    insert into client_releases(
      id, tenant_id, version, executable_name, executable_sha256, executable_size, executable_object_key,
      sidecar_name, sidecar_sha256, sidecar_size, sidecar_object_key, signer_fingerprint_sha256,
      sidecar_metadata, status
    ) values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14)
  `, values)
}

test('derives a tenant-separated enrollment token HMAC key with the required HKDF context', () => {
  const masterKey = Buffer.alloc(32, 0x42)
  const tenantOne = deriveEnrollmentTokenHmacKey(masterKey, 'tenant-a')
  const tenantTwo = deriveEnrollmentTokenHmacKey(masterKey, 'tenant-b')
  const expected = Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0),
    Buffer.from('PersonalSafer/enrollment-token/v1/tenant-a', 'utf8'), 32))

  assert.deepEqual(tenantOne, expected)
  assert.notDeepEqual(tenantOne, tenantTwo)
  assert.throws(() => deriveEnrollmentTokenHmacKey(Buffer.alloc(31), 'tenant-a'),
    /ENROLLMENT_TOKEN_MASTER_KEY_INVALID/)
  assert.throws(() => deriveEnrollmentTokenHmacKey(masterKey, '../tenant'), /ENROLLMENT_TENANT_ID_INVALID/)
})

test('creates keyed token fingerprints and strictly rejects malformed tokens and keys', () => {
  const key = deriveEnrollmentTokenHmacKey(Buffer.alloc(32, 0x24), 'tenant-a')
  const token = 'A'.repeat(43)
  assert.match(enrollmentTokenFingerprint(key, token), /^[a-f0-9]{64}$/u)
  assert.notEqual(enrollmentTokenFingerprint(key, token),
    enrollmentTokenFingerprint(deriveEnrollmentTokenHmacKey(Buffer.alloc(32, 0x24), 'tenant-b'), token))
  assert.throws(() => enrollmentTokenFingerprint(Buffer.alloc(31), token), /ENROLLMENT_TOKEN_HMAC_KEY_INVALID/)
  for (const malformed of ['', 'short', 'A'.repeat(42), 'A'.repeat(44), `${'A'.repeat(42)}+`, `${'A'.repeat(42)}B`]) {
    assert.throws(() => enrollmentTokenFingerprint(key, malformed), /ENROLLMENT_TOKEN_INVALID/)
  }
})

test('client release migration creates the release table and extends enrollment tokens', async () => {
  const pool = await createDatabase()
  const columns = await pool.query(`
    select table_name, column_name from information_schema.columns
    where table_schema = 'public' and table_name in ('client_releases', 'enrollment_tokens')
  `)
  const names = new Set(columns.rows.map((row: { table_name: string; column_name: string }) =>
    `${row.table_name}.${row.column_name}`))
  for (const column of [
    'client_releases.id', 'client_releases.tenant_id', 'client_releases.version',
    'client_releases.executable_name', 'client_releases.executable_sha256', 'client_releases.executable_size',
    'client_releases.executable_object_key', 'client_releases.sidecar_name', 'client_releases.sidecar_sha256',
    'client_releases.sidecar_size', 'client_releases.sidecar_object_key',
    'client_releases.signer_fingerprint_sha256', 'client_releases.sidecar_metadata', 'client_releases.status',
    'client_releases.created_by', 'client_releases.created_at', 'client_releases.published_at',
    'client_releases.disabled_at', 'enrollment_tokens.client_release_id', 'enrollment_tokens.revoked_at',
  ]) assert(names.has(column), `missing column ${column}`)
  await pool.end()
})

test('client release migration enforces hashes, positive sizes, status, uniqueness, and foreign keys', async () => {
  const pool = await createDatabase()
  await insertRelease(pool, releaseValues('release-1', '1.0.0'))

  const badHash = releaseValues('bad-hash', '1.0.1')
  badHash[4] = 'A'.repeat(64)
  await assert.rejects(() => insertRelease(pool, badHash))
  const badSize = releaseValues('bad-size', '1.0.2')
  badSize[5] = 0
  await assert.rejects(() => insertRelease(pool, badSize))
  const badStatus = releaseValues('bad-status', '1.0.3')
  badStatus[13] = 'deleted'
  await assert.rejects(() => insertRelease(pool, badStatus))

  await assert.rejects(() => insertRelease(pool, releaseValues('duplicate-version', '1.0.0', HASH_C, HASH_A)))
  await assert.rejects(() => insertRelease(pool, releaseValues('duplicate-artifacts', '2.0.0')))
  await assert.rejects(() => pool.query(`
    insert into client_releases(
      id, tenant_id, version, executable_name, executable_sha256, executable_size, executable_object_key,
      sidecar_name, sidecar_sha256, sidecar_size, sidecar_object_key, signer_fingerprint_sha256,
      sidecar_metadata, status, created_by
    ) values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15)
  `, [...releaseValues('bad-actor', '3.0.0', HASH_B, HASH_C), 'missing-admin']))
  await assert.rejects(() => pool.query(`
    insert into enrollment_tokens(id, token_hash, expires_at, client_release_id)
    values('token-1', $1, '2026-08-14T00:00:00.000Z', 'missing-release')
  `, ['d'.repeat(64)]))
  await pool.end()
})

test('client release migration rejects an invalid sidecar SHA-256', async () => {
  const pool = await createDatabase()
  const uppercase = releaseValues('bad-sidecar-uppercase', '1.0.0')
  uppercase[8] = 'B'.repeat(64)
  await assert.rejects(() => insertRelease(pool, uppercase))
  const short = releaseValues('bad-sidecar-short', '1.0.1')
  short[8] = 'b'.repeat(63)
  await assert.rejects(() => insertRelease(pool, short))
  await pool.end()
})

test('client release migration rejects a non-positive sidecar size', async () => {
  const pool = await createDatabase()
  const values = releaseValues('bad-sidecar-size', '1.0.0')
  values[9] = 0
  await assert.rejects(() => insertRelease(pool, values))
  await pool.end()
})

test('client release migration rejects an invalid signer certificate fingerprint', async () => {
  const pool = await createDatabase()
  const values = releaseValues('bad-signer-fingerprint', '1.0.0')
  values[11] = 'not-a-sha256-fingerprint'
  await assert.rejects(() => insertRelease(pool, values))
  await pool.end()
})

test('client release uniqueness is scoped to each tenant', async () => {
  const pool = await createDatabase()
  await insertRelease(pool, releaseValues('tenant-a-version', '1.0.0', HASH_A, HASH_B, 'tenant-a'))
  await insertRelease(pool, releaseValues('tenant-b-version', '1.0.0', HASH_B, HASH_C, 'tenant-b'))
  await insertRelease(pool, releaseValues('tenant-a-artifacts', '2.0.0', HASH_C, HASH_A, 'tenant-a'))
  await insertRelease(pool, releaseValues('tenant-b-artifacts', '3.0.0', HASH_C, HASH_A, 'tenant-b'))

  const count = await pool.query('select count(*)::int as count from client_releases')
  assert.equal(count.rows[0].count, 4)
  await pool.end()
})
