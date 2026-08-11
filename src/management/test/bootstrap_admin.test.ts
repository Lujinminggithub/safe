import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { newDb } from 'pg-mem'

import {
  ensureBootstrapAdmin,
  type BootstrapAdminClient,
  type BootstrapAdminPool,
} from '../src/auth/bootstrap_admin.ts'
import { hashBootstrapPassword, hashPassword, verifyPassword } from '../src/auth/passwords.ts'
import { runMigrations } from '../src/database.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')

async function createDatabase(t: TestContext) {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  t.after(() => pool.end())
  await runMigrations(pool, migrationDirectory)
  return pool
}

async function lockCompatiblePool(pool: BootstrapAdminPool): Promise<BootstrapAdminPool> {
  return {
    async connect() {
      const client = await pool.connect()
      return {
        async query(sql: string, values?: unknown[]) {
          if (sql === 'lock table admin_users in share row exclusive mode') return { rows: [], rowCount: 0 }
          return client.query(sql, values)
        },
        release() { client.release() },
      }
    },
  }
}

test('bootstrap password hashing accepts only the fixed initial password', async () => {
  const encoded = await hashBootstrapPassword('admin123')
  assert.equal(await verifyPassword(encoded, 'admin123'), true)
  await assert.rejects(() => hashBootstrapPassword('admin1234'), /BOOTSTRAP_PASSWORD_INVALID/)
})

test('bootstrap creates one admin with mandatory setup and never overwrites it', async (t) => {
  const pool = await createDatabase(t)
  const bootstrapPool = await lockCompatiblePool(pool)

  await ensureBootstrapAdmin(bootstrapPool)
  const users = await pool.query(`
    select username, password_hash, role, must_change_password, must_enroll_totp
    from admin_users
  `)
  assert.equal(users.rowCount, 1)
  const user = users.rows[0]
  assert(user)
  assert.equal(user.username, 'admin')
  assert.equal(user.role, 'system_admin')
  assert.equal(await verifyPassword(user.password_hash, 'admin123'), true)
  assert.equal(user.must_change_password, true)
  assert.equal(user.must_enroll_totp, true)

  const changedHash = await hashPassword('Changed administrator password 2026!')
  await pool.query(`
    update admin_users
    set password_hash = $1, must_change_password = false, must_enroll_totp = false
    where username = 'admin'
  `, [changedHash])
  await ensureBootstrapAdmin(bootstrapPool)

  const unchanged = await pool.query(`
    select password_hash, must_change_password, must_enroll_totp
    from admin_users where username = 'admin'
  `)
  assert.equal(unchanged.rowCount, 1)
  const unchangedUser = unchanged.rows[0]
  assert(unchangedUser)
  assert.equal(unchangedUser.password_hash, changedHash)
  assert.equal(unchangedUser.must_change_password, false)
  assert.equal(unchangedUser.must_enroll_totp, false)
})

test('bootstrap does not create admin when any user already exists', async (t) => {
  const pool = await createDatabase(t)
  const bootstrapPool = await lockCompatiblePool(pool)
  const passwordHash = await hashPassword('Existing administrator password 2026!')
  await pool.query(`
    insert into admin_users(id, username, password_hash, role)
    values($1, $2, $3, $4)
  `, ['existing-user', 'operator', passwordHash, 'policy_admin'])

  await ensureBootstrapAdmin(bootstrapPool)

  const users = await pool.query(`
    select username, password_hash, must_change_password, must_enroll_totp
    from admin_users order by username
  `)
  assert.equal(users.rowCount, 1)
  const existingUser = users.rows[0]
  assert(existingUser)
  assert.equal(existingUser.username, 'operator')
  assert.equal(existingUser.password_hash, passwordHash)
  assert.equal(existingUser.must_change_password, false)
  assert.equal(existingUser.must_enroll_totp, false)
})

test('migration adds bootstrap and uninstall authorization schema', async (t) => {
  const pool = await createDatabase(t)

  const columns = await pool.query(`
    select table_name, column_name
    from information_schema.columns
    where table_schema = 'public'
      and table_name in (
        'admin_sessions', 'devices', 'uninstall_authorizations',
        'uninstall_authorization_attempts', 'offline_uninstall_nonces', 'uninstall_device_authorization_locks'
      )
  `)
  const present = new Set(columns.rows.map((column: { table_name: string; column_name: string }) =>
    `${column.table_name}.${column.column_name}`))
  for (const column of [
    'admin_sessions.bootstrap_only',
    'devices.installation_id',
    'uninstall_authorizations.code_hash',
    'uninstall_authorizations.device_id',
    'uninstall_authorizations.installation_id',
    'uninstall_authorizations.expires_at',
    'uninstall_authorizations.used_at',
    'uninstall_authorizations.failed_attempts',
    'uninstall_authorizations.locked_until',
    'uninstall_authorizations.created_by',
    'uninstall_authorizations.reason',
    'uninstall_authorization_attempts.authorization_id',
    'offline_uninstall_nonces.nonce_hash',
    'uninstall_device_authorization_locks.device_id',
    'uninstall_device_authorization_locks.failed_attempts',
    'uninstall_device_authorization_locks.locked_until',
    'uninstall_device_authorization_locks.updated_at',
  ]) assert(present.has(column), `missing ${column}`)

  const passwordHash = await hashPassword('Schema verification password 2026!')
  await pool.query(`
    insert into admin_users(id, username, password_hash, role)
    values($1, $2, $3, $4)
  `, ['schema-admin', 'schema-admin', passwordHash, 'system_admin'])
  await pool.query(`
    insert into admin_sessions(id, user_id, token_hash, csrf_hash, expires_at)
    values($1, $2, $3, $4, $5)
  `, ['schema-session', 'schema-admin', 'token-hash', 'csrf-hash', '2026-12-01T00:00:00.000Z'])
  const session = await pool.query('select bootstrap_only from admin_sessions where id = $1', ['schema-session'])
  const storedSession = session.rows[0]
  assert(storedSession)
  assert.equal(storedSession.bootstrap_only, false)
  await pool.query(`
    insert into devices(id, name, agent_version, state, last_seen_at)
    values($1, $2, $3, $4, $5)
  `, ['schema-device', 'SCHEMA-DEVICE', '1.0.0.1', 'protected', '2026-08-11T00:00:00.000Z'])
  const authorization = [
    'authorization-1', 'code-hash-1', 'schema-device', 'installation-1',
    '2026-12-01T00:00:00.000Z', 'schema-admin', 'retire device',
  ]
  await pool.query(`
    insert into uninstall_authorizations(
      id, code_hash, device_id, installation_id, expires_at, created_by, reason
    ) values($1, $2, $3, $4, $5, $6, $7)
  `, authorization)
  const storedAuthorization = await pool.query(
    'select failed_attempts from uninstall_authorizations where id = $1', ['authorization-1'])
  const storedAuthorizationRow = storedAuthorization.rows[0]
  assert(storedAuthorizationRow)
  assert.equal(storedAuthorizationRow.failed_attempts, 0)
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorizations(
      id, code_hash, device_id, installation_id, expires_at, created_by, reason
    ) values($1, $2, $3, $4, $5, $6, $7)
  `, ['authorization-2', 'code-hash-1', 'schema-device', 'installation-1',
    '2026-12-01T00:00:00.000Z', 'schema-admin', 'duplicate code']))
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorizations(
      id, code_hash, device_id, installation_id, expires_at, failed_attempts, created_by, reason
    ) values($1, $2, $3, $4, $5, $6, $7, $8)
  `, ['authorization-3', 'code-hash-3', 'schema-device', 'installation-1',
    '2026-12-01T00:00:00.000Z', -1, 'schema-admin', 'negative failures']))
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorizations(
      id, code_hash, device_id, installation_id, expires_at, created_by, reason
    ) values($1, $2, $3, $4, $5, $6, $7)
  `, ['authorization-4', 'code-hash-4', 'missing-device', 'installation-1',
    '2026-12-01T00:00:00.000Z', 'schema-admin', 'missing device']))
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorizations(
      id, code_hash, device_id, installation_id, expires_at, created_by, reason
    ) values($1, $2, $3, $4, $5, $6, $7)
  `, ['authorization-5', 'code-hash-5', 'schema-device', 'installation-1',
    '2026-12-01T00:00:00.000Z', 'missing-admin', 'missing creator']))
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorizations(
      id, code_hash, device_id, installation_id, expires_at, created_by, reason
    ) values($1, $2, $3, $4, $5, $6, $7)
  `, ['authorization-6', 'code-hash-6', 'schema-device', 'installation-1',
    '2026-12-01T00:00:00.000Z', 'schema-admin', '']))
  await pool.query(`
    insert into uninstall_authorization_attempts(authorization_id, device_id, outcome)
    values($1, $2, $3)
  `, ['authorization-1', 'schema-device', 'success'])
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorization_attempts(authorization_id, device_id, outcome)
    values($1, $2, $3)
  `, ['authorization-1', 'schema-device', 'unexpected']))
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorization_attempts(authorization_id, device_id, outcome)
    values($1, $2, $3)
  `, ['missing-authorization', 'schema-device', 'success']))
  await assert.rejects(() => pool.query(`
    insert into uninstall_authorization_attempts(authorization_id, device_id, outcome)
    values($1, $2, $3)
  `, ['authorization-1', 'missing-device', 'success']))
  await pool.query(`
    insert into offline_uninstall_nonces(id, nonce_hash, device_id, installation_id, expires_at)
    values($1, $2, $3, $4, $5)
  `, ['nonce-1', 'nonce-hash-1', 'schema-device', 'installation-1', '2026-12-01T00:00:00.000Z'])
  await assert.rejects(() => pool.query(`
    insert into offline_uninstall_nonces(id, nonce_hash, device_id, installation_id, expires_at)
    values($1, $2, $3, $4, $5)
  `, ['nonce-2', 'nonce-hash-1', 'schema-device', 'installation-1', '2026-12-01T00:00:00.000Z']))
  await assert.rejects(() => pool.query(`
    insert into offline_uninstall_nonces(id, nonce_hash, device_id, installation_id, expires_at)
    values($1, $2, $3, $4, $5)
  `, ['nonce-3', 'nonce-hash-3', 'missing-device', 'installation-1', '2026-12-01T00:00:00.000Z']))

  const migrationSql = await readFile(join(migrationDirectory, '002_bootstrap_uninstall_authorization.sql'), 'utf8')
  const deviceLockMigrationSql = await readFile(
    join(migrationDirectory, '003_uninstall_device_authorization_locks.sql'), 'utf8')
  for (const definition of [
    /create index if not exists idx_uninstall_authorizations_device_installation_expires\s+on uninstall_authorizations\(device_id, installation_id, expires_at\);/u,
    /create index if not exists idx_uninstall_authorization_attempts_authorization_time\s+on uninstall_authorization_attempts\(authorization_id, attempted_at desc\);/u,
    /create index if not exists idx_offline_uninstall_nonces_device_installation_expires\s+on offline_uninstall_nonces\(device_id, installation_id, expires_at\);/u,
  ]) assert.match(migrationSql, definition)
  assert.match(deviceLockMigrationSql, /check\s*\(locked_until is null or failed_attempts >= 5\)/u)
})

test('bootstrap uses one locked transaction and releases the checked-out client', async () => {
  const queries: string[] = []
  let releases = 0
  const client: BootstrapAdminClient = {
    async query(sql: string) {
      queries.push(sql.replace(/\s+/gu, ' ').trim().toLowerCase())
      if (sql.includes('select exists')) return { rows: [{ present: true }], rowCount: 1 }
      return { rows: [], rowCount: 1 }
    },
    release() { releases++ },
  }
  const pool: BootstrapAdminPool = { async connect() { return client } }

  await ensureBootstrapAdmin(pool)

  assert.equal(releases, 1)
  assert.deepEqual(queries, [
    'begin',
    'lock table admin_users in share row exclusive mode',
    'select exists(select 1 from admin_users) as present',
    'commit',
  ])
})

test('bootstrap rolls back an insert failure, preserves it, and releases the client once', async () => {
  const insertError = new Error('INSERT_FAILED')
  const queries: string[] = []
  const releaseReasons: Array<Error | boolean | undefined> = []
  const client: BootstrapAdminClient = {
    async query(sql: string) {
      const normalized = sql.replace(/\s+/gu, ' ').trim().toLowerCase()
      queries.push(normalized)
      if (normalized.includes('select exists')) return { rows: [{ present: false }], rowCount: 1 }
      if (normalized.startsWith('insert into admin_users')) throw insertError
      return { rows: [], rowCount: 0 }
    },
    release(reason?: Error | boolean) { releaseReasons.push(reason) },
  }
  const pool: BootstrapAdminPool = { async connect() { return client } }

  await assert.rejects(() => ensureBootstrapAdmin(pool), (error) => error === insertError)

  assert.deepEqual(queries, [
    'begin',
    'lock table admin_users in share row exclusive mode',
    'select exists(select 1 from admin_users) as present',
    'insert into admin_users( id, username, password_hash, role, must_change_password, must_enroll_totp ) values($1, \'admin\', $2, \'system_admin\', true, true) on conflict (username) do nothing',
    'rollback',
  ])
  assert.deepEqual(releaseReasons, [undefined])
  assert.equal(queries.includes('commit'), false)
})

test('bootstrap discards the client when rollback fails without masking the insert failure', async () => {
  const insertError = new Error('INSERT_FAILED')
  const rollbackError = new Error('ROLLBACK_FAILED')
  const releaseReasons: Array<Error | boolean | undefined> = []
  const client: BootstrapAdminClient = {
    async query(sql: string) {
      const normalized = sql.replace(/\s+/gu, ' ').trim().toLowerCase()
      if (normalized.includes('select exists')) return { rows: [{ present: false }], rowCount: 1 }
      if (normalized.startsWith('insert into admin_users')) throw insertError
      if (normalized === 'rollback') throw rollbackError
      return { rows: [], rowCount: 0 }
    },
    release(reason?: Error | boolean) { releaseReasons.push(reason) },
  }
  const pool: BootstrapAdminPool = { async connect() { return client } }

  await assert.rejects(() => ensureBootstrapAdmin(pool), (error) => error === insertError)

  assert.deepEqual(releaseReasons, [true])
})

test('concurrent bootstrap calls serialize on the table lock and create one admin', async () => {
  let locked = false
  const waiters: Array<() => void> = []
  let adminCount = 0
  let releases = 0
  const acquire = async () => {
    if (!locked) {
      locked = true
      return
    }
    await new Promise<void>((resolve) => waiters.push(resolve))
  }
  const release = () => {
    const next = waiters.shift()
    if (next) next()
    else locked = false
  }
  const pool: BootstrapAdminPool = {
    async connect() {
      let holdsLock = false
      return {
        async query(sql: string) {
          const normalized = sql.replace(/\s+/gu, ' ').trim().toLowerCase()
          if (normalized === 'begin') return { rows: [], rowCount: 0 }
          if (normalized === 'lock table admin_users in share row exclusive mode') {
            await acquire()
            holdsLock = true
            return { rows: [], rowCount: 0 }
          }
          if (normalized.includes('select exists')) return { rows: [{ present: adminCount === 1 }], rowCount: 1 }
          if (normalized.startsWith('insert into admin_users')) {
            assert.equal(holdsLock, true)
            adminCount++
            return { rows: [], rowCount: 1 }
          }
          if (normalized === 'commit') {
            if (holdsLock) release()
            holdsLock = false
            return { rows: [], rowCount: 0 }
          }
          if (normalized === 'rollback') {
            if (holdsLock) release()
            holdsLock = false
            return { rows: [], rowCount: 0 }
          }
          throw new Error(`unexpected query: ${normalized}`)
        },
        release() { releases++ },
      }
    },
  }

  await Promise.all([ensureBootstrapAdmin(pool), ensureBootstrapAdmin(pool)])

  assert.equal(adminCount, 1)
  assert.equal(releases, 2)
})

test('bootstrap waits for a prior user insert and skips creation after the lock is released', async () => {
  let writerOwnsLock = true
  let releaseWriter: (() => void) | undefined
  const writerReleased = new Promise<void>((resolve) => { releaseWriter = resolve })
  let notifyBootstrapWait: (() => void) | undefined
  const bootstrapWaits = new Promise<void>((resolve) => { notifyBootstrapWait = resolve })
  let existingUserCount = 0
  let insertedAdminCount = 0
  const pool: BootstrapAdminPool = {
    async connect() {
      let holdsLock = false
      return {
        async query(sql: string) {
          const normalized = sql.replace(/\s+/gu, ' ').trim().toLowerCase()
          if (normalized === 'begin') return { rows: [], rowCount: 0 }
          if (normalized === 'lock table admin_users in share row exclusive mode') {
            if (writerOwnsLock) {
              notifyBootstrapWait?.()
              await writerReleased
            }
            holdsLock = true
            return { rows: [], rowCount: 0 }
          }
          if (normalized.includes('select exists')) {
            return { rows: [{ present: existingUserCount > 0 }], rowCount: 1 }
          }
          if (normalized.startsWith('insert into admin_users')) {
            assert.equal(holdsLock, true)
            insertedAdminCount++
            return { rows: [], rowCount: 1 }
          }
          if (normalized === 'commit') return { rows: [], rowCount: 0 }
          if (normalized === 'rollback') return { rows: [], rowCount: 0 }
          throw new Error(`unexpected query: ${normalized}`)
        },
        release() {},
      }
    },
  }

  const bootstrap = ensureBootstrapAdmin(pool)
  await bootstrapWaits
  existingUserCount = 1
  writerOwnsLock = false
  releaseWriter?.()
  await bootstrap

  assert.equal(insertedAdminCount, 0)
})

test('management tests require a Node version that can execute TypeScript directly', async () => {
  const manifest = JSON.parse(await readFile(join(here, '..', 'package.json'), 'utf8')) as {
    engines: { node: string }
    scripts: Record<string, string>
  }
  assert.equal(manifest.engines.node, '>=22.18.0')
  assert.equal(manifest.scripts['test:bootstrap'], 'node --test test/bootstrap_admin.test.ts')
})
