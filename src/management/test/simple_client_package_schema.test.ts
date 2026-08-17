import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { runMigrations } from '../src/database.ts'
import { newPostgresTestDb } from './pg_mem.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')
const HASH_A = 'a'.repeat(64)
const HASH_B = 'b'.repeat(64)

async function createDatabase() {
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  await pool.query(`
    insert into admin_users(id, username, password_hash, role)
    values('admin-1', 'admin', 'hash', 'system_admin')
  `)
  return pool
}

async function insertRelease(pool: { query: (sql: string, values?: unknown[]) => Promise<unknown> }, input: {
  id: string
  tenantId?: string
  version?: string
  executableSha256?: string
  zipSha256?: string
}) {
  await pool.query(`
    insert into client_package_releases(
      id, tenant_id, version, executable_name, executable_sha256, executable_size,
      executable_object_key, zip_name, zip_sha256, zip_size, zip_object_key,
      bootstrap_json, created_by
    ) values($1, $2, $3, $4, $5, 1024, $6, $7, $8, 2048, $9, $10::jsonb, 'admin-1')
  `, [
    input.id,
    input.tenantId ?? 'tenant-a',
    input.version ?? '1.0.0',
    `PersonalSafer Setup ${input.version ?? '1.0.0'}.exe`,
    input.executableSha256 ?? HASH_A,
    `objects/sha256/aa/${input.executableSha256 ?? HASH_A}`,
    `PersonalSafer-${input.version ?? '1.0.0'}.zip`,
    input.zipSha256 ?? HASH_B,
    `objects/sha256/bb/${input.zipSha256 ?? HASH_B}`,
    JSON.stringify({ version: 1, managementUrl: 'https://management.example.test' }),
  ])
}

test('migration creates simple package, current pointer, and installation identity tables', async () => {
  const pool = await createDatabase()
  const result = await pool.query(`
    select table_name, column_name from information_schema.columns
    where table_schema = 'public' and table_name in (
      'client_package_releases', 'client_package_current', 'device_installations'
    )
  `)
  const columns = new Set(result.rows.map((row: { table_name: string; column_name: string }) =>
    `${row.table_name}.${row.column_name}`))
  for (const expected of [
    'client_package_releases.executable_sha256', 'client_package_releases.zip_sha256',
    'client_package_releases.bootstrap_json', 'client_package_current.release_id',
    'device_installations.tenant_id', 'device_installations.device_id',
    'device_installations.installation_id', 'device_installations.public_key_sha256',
    'device_installations.certificate_id',
  ]) assert(columns.has(expected), `missing column ${expected}`)
  await pool.end()
})

test('package hashes, sizes, actor, and tenant-scoped uniqueness are enforced', async () => {
  const pool = await createDatabase()
  await insertRelease(pool, { id: 'release-a' })

  await assert.rejects(() => insertRelease(pool, {
    id: 'bad-executable-hash', version: '1.0.1', executableSha256: 'A'.repeat(64),
  }))
  await assert.rejects(() => insertRelease(pool, {
    id: 'bad-zip-hash', version: '1.0.2', executableSha256: 'c'.repeat(64), zipSha256: 'short',
  }))
  await assert.rejects(() => pool.query(`
    update client_package_releases set zip_size = 0 where id = 'release-a'
  `))
  await assert.rejects(() => insertRelease(pool, {
    id: 'duplicate-version', version: '1.0.0', executableSha256: 'd'.repeat(64), zipSha256: 'e'.repeat(64),
  }))
  await assert.rejects(() => insertRelease(pool, {
    id: 'duplicate-executable', version: '2.0.0', executableSha256: HASH_A, zipSha256: 'f'.repeat(64),
  }))

  await insertRelease(pool, {
    id: 'tenant-b', tenantId: 'tenant-b', version: '1.0.0', executableSha256: HASH_A,
  })
  await assert.rejects(() => pool.query(`
    update client_package_releases set created_by = 'missing-admin' where id = 'release-a'
  `))
  await pool.end()
})

test('current package pointer is unique per tenant and references a release', async () => {
  const pool = await createDatabase()
  await insertRelease(pool, { id: 'release-a' })
  await insertRelease(pool, {
    id: 'release-b', version: '2.0.0', executableSha256: 'c'.repeat(64), zipSha256: 'd'.repeat(64),
  })
  await pool.query(`
    insert into client_package_current(tenant_id, release_id, updated_by)
    values('tenant-a', 'release-a', 'admin-1')
  `)
  await assert.rejects(() => pool.query(`
    insert into client_package_current(tenant_id, release_id, updated_by)
    values('tenant-a', 'release-b', 'admin-1')
  `))
  await assert.rejects(() => pool.query(`
    insert into client_package_current(tenant_id, release_id)
    values('tenant-b', 'missing-release')
  `))
  await assert.rejects(() => pool.query(`
    insert into client_package_current(tenant_id, release_id)
    values('tenant-b', 'release-a')
  `))
  await pool.end()
})

test('device installation identity binds a unique installation to a device and public key', async () => {
  const pool = await createDatabase()
  await pool.query(`
    insert into devices(id, name, agent_version, state, last_seen_at)
    values('device-a', 'Workstation', '1.0.0', 'attention', now())
  `)
  await pool.query(`
    insert into device_certificates(id, device_id, serial_number, fingerprint_sha256, certificate_pem,
      issued_at, expires_at)
    values('certificate-a', 'device-a', 'serial-a', $1, 'certificate', now(), now() + interval '1 day')
  `, [HASH_B])
  await pool.query(`
    insert into device_installations(id, tenant_id, device_id, installation_id, public_key_sha256, certificate_id)
    values('installation-a', 'tenant-a', 'device-a', '11111111-1111-4111-8111-111111111111', $1, 'certificate-a')
  `, [HASH_A])
  await assert.rejects(() => pool.query(`
    insert into device_installations(id, tenant_id, device_id, installation_id, public_key_sha256, certificate_id)
    values('installation-b', 'tenant-a', 'device-a', '11111111-1111-4111-8111-111111111111', $1, 'certificate-a')
  `, [HASH_B]))
  await assert.rejects(() => pool.query(`
    insert into device_installations(id, tenant_id, device_id, installation_id, public_key_sha256, certificate_id)
    values('installation-c', 'tenant-a', 'device-a', '22222222-2222-4222-8222-222222222222', 'invalid', 'certificate-a')
  `))
  await assert.rejects(() => pool.query(`
    insert into device_installations(id, tenant_id, device_id, installation_id, public_key_sha256, certificate_id)
    values('installation-d', 'tenant-a', 'missing-device', '33333333-3333-4333-8333-333333333333', $1, 'certificate-a')
  `, [HASH_B]))
  await pool.end()
})
