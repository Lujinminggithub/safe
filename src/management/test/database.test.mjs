import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { newDb } from 'pg-mem'

import { loadConfig } from '../src/config.ts'
import { runMigrations } from '../src/database.ts'
import { DeviceRepository } from '../src/repositories/device_repository.ts'
import { PolicyRepository } from '../src/repositories/policy_repository.ts'
import { TaskRepository } from '../src/repositories/task_repository.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')

test('configuration requires PostgreSQL and strong service secrets', () => {
  assert.throws(() => loadConfig({}), /CONFIG_DATABASE_URL_REQUIRED/)
  assert.throws(() => loadConfig({
    PS_DATABASE_URL: 'postgresql://localhost/personalsafer',
    PS_SESSION_SECRET: 'short',
    PS_MASTER_KEY: 'short',
  }), /CONFIG_SESSION_SECRET_INVALID/)
  const config = loadConfig({
    PS_DATABASE_URL: 'postgresql://localhost/personalsafer',
    PS_REDIS_URL: 'redis://localhost:6379',
    PS_SESSION_SECRET: 's'.repeat(32),
    PS_MASTER_KEY: Buffer.alloc(32, 7).toString('base64'),
  })
  assert.equal(config.databaseUrl, 'postgresql://localhost/personalsafer')
  assert.equal(config.port, 8443)
})

async function createDatabase() {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  return pool
}

test('migrations are repeatable and create the complete initial schema', async () => {
  const pool = await createDatabase()
  await runMigrations(pool, migrationDirectory)
  const rows = await pool.query(`select table_name from information_schema.tables where table_schema = 'public'`)
  const names = new Set(rows.rows.map((row) => row.table_name))
  for (const table of [
    'admin_users', 'admin_sessions', 'devices', 'device_certificates', 'enrollment_tokens',
    'policy_drafts', 'policy_versions', 'policy_assignments', 'device_health_samples',
    'security_events', 'remote_tasks', 'scan_tasks', 'audit_log',
  ]) assert(names.has(table), `missing table ${table}`)
  await pool.end()
})

test('policy generations are monotonic and published rows are immutable', async () => {
  const pool = await createDatabase()
  const repository = new PolicyRepository(pool)
  const first = await repository.publish({ canonicalJson: '{}', signature: 'sig-1', actorId: null })
  const second = await repository.publish({ canonicalJson: '{"enabled":true}', signature: 'sig-2', actorId: null })
  assert.equal(second.generation, first.generation + 1)
  await assert.rejects(() => repository.replacePublished(first.id, '{}'), /POLICY_IMMUTABLE/)
  await pool.end()
})

test('device health upsert preserves identity and advances current state', async () => {
  const pool = await createDatabase()
  const repository = new DeviceRepository(pool)
  await repository.upsertHealth({
    id: 'device-1',
    name: 'WIN-CLIENT',
    agentVersion: '1.0.0.1',
    state: 'protected',
    policyGeneration: 3,
    observedAt: '2026-08-09T10:00:00.000Z',
  })
  await repository.upsertHealth({
    id: 'device-1',
    name: 'WIN-CLIENT',
    agentVersion: '1.0.0.1',
    state: 'attention',
    policyGeneration: 4,
    observedAt: '2026-08-09T10:01:00.000Z',
  })
  const device = await repository.findById('device-1')
  assert.equal(device?.state, 'attention')
  assert.equal(device?.policyGeneration, 4)
  const samples = await pool.query(`select count(*)::int as count from device_health_samples where device_id = $1`, ['device-1'])
  assert.equal(samples.rows[0].count, 2)
  await pool.end()
})

test('remote task idempotency returns the original task', async () => {
  const pool = await createDatabase()
  const devices = new DeviceRepository(pool)
  await devices.upsertHealth({
    id: 'device-1',
    name: 'WIN-CLIENT',
    agentVersion: '1.0.0.1',
    state: 'protected',
    policyGeneration: 3,
    observedAt: '2026-08-09T10:00:00.000Z',
  })
  const repository = new TaskRepository(pool)
  const input = {
    deviceId: 'device-1',
    type: 'quick_scan',
    payload: {},
    idempotencyKey: 'scan-device-1-20260809',
    expiresAt: '2026-08-09T11:00:00.000Z',
    actorId: null,
  }
  const first = await repository.create(input)
  const duplicate = await repository.create(input)
  assert.equal(duplicate.id, first.id)
  assert.equal(duplicate.created, false)
  const count = await pool.query(`select count(*)::int as count from remote_tasks`)
  assert.equal(count.rows[0].count, 1)
  await pool.end()
})
