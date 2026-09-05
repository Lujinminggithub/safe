import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'

import { Pool } from 'pg'

import { UninstallAuthorizationService } from '../src/uninstall/uninstall_authorization_service.ts'
import { deriveUninstallCodeHmacKey } from '../src/uninstall/uninstall_code_key.ts'
import { UninstallTicketSigner } from '../src/uninstall/uninstall_ticket_signer.ts'

// CI and Task10 must set PS_TEST_DATABASE_URL to a dedicated database whose name contains "test".
const testDatabaseUrl = process.env.PS_TEST_DATABASE_URL
const migrationDirectory = join(import.meta.dirname, '..', 'src', 'migrations')

async function applyActualMigrations(pool: Pool): Promise<void> {
  const files = (await readdir(migrationDirectory)).filter((name) => /^\d+_[a-z0-9_]+\.sql$/u.test(name)).sort()
  const client = await pool.connect()
  try {
    await client.query('begin')
    for (const name of files) await client.query(await readFile(join(migrationDirectory, name), 'utf8'))
    await client.query('commit')
  } catch (error) {
    await client.query('rollback')
    throw error
  } finally {
    client.release()
  }
}

test('real PostgreSQL serializes uninstall device locks and one-time redemption', {
  skip: testDatabaseUrl ? false : 'PS_TEST_DATABASE_URL is required for the PostgreSQL integration gate',
}, async () => {
  const parsed = new URL(testDatabaseUrl!)
  const databaseName = decodeURIComponent(parsed.pathname.replace(/^\//u, ''))
  if (!/test/iu.test(databaseName)) throw new Error('POSTGRES_INTEGRATION_DATABASE_MUST_BE_TEST_ONLY')

  const schema = `uninstall_it_${process.pid}_${randomUUID().replaceAll('-', '')}`
  const administrationPool = new Pool({ connectionString: testDatabaseUrl, max: 2 })
  let applicationPool: Pool | undefined
  try {
    await administrationPool.query(`create schema "${schema}"`)
    applicationPool = new Pool({
      connectionString: testDatabaseUrl,
      max: 10,
      options: `-c search_path=${schema} -c lock_timeout=2000ms -c statement_timeout=10000ms`,
    })
    await applyActualMigrations(applicationPool)
    const now = new Date('2026-08-12T00:00:00.000Z')
    await applicationPool.query(`
      insert into admin_users(id, username, password_hash, role, status)
      values('admin-it', 'admin-it', 'not-used', 'system_admin', 'active')
    `)
    await applicationPool.query(`
      insert into devices(id, name, agent_version, state, last_seen_at, installation_id)
      values('device-it', 'HOST-IT', '1.0.0.1', 'protected', $1, 'install-it')
    `, [now.toISOString()])
    const signer = await UninstallTicketSigner.generate('uninstall-it-key')
    const service = new UninstallAuthorizationService({
      pool: applicationPool,
      tenantId: 'tenant-it',
      codeHmacKey: deriveUninstallCodeHmacKey(Buffer.alloc(32, 0x33), 'tenant-it'),
      ticketSigner: signer,
      now: () => now,
    })

    const firstFailures = await Promise.allSettled([
      service.redeem({ deviceId: 'device-it', installationId: 'missing', code: '00000000', ipAddress: null }),
      service.redeem({ deviceId: 'device-it', installationId: 'missing', code: '00000000', ipAddress: null }),
    ])
    assert.equal(firstFailures.every((result) => result.status === 'rejected'), true)
    assert.equal((await applicationPool.query(
      "select failed_attempts from uninstall_device_authorization_locks where device_id='device-it'"
    )).rows[0].failed_attempts, 2)

    const issued = await service.issue({ deviceId: 'device-it', installationId: 'install-it', reason: 'integration',
      actorId: 'admin-it', ipAddress: null })
    const concurrentRedeem = await Promise.allSettled([
      service.redeem({ deviceId: 'device-it', installationId: 'install-it', code: issued.code, ipAddress: null }),
      service.redeem({ deviceId: 'device-it', installationId: 'install-it', code: issued.code, ipAddress: null }),
    ])
    assert.equal(concurrentRedeem.filter((result) => result.status === 'fulfilled').length, 1)
    assert.equal(concurrentRedeem.filter((result) => result.status === 'rejected').length, 1)

    const blocker = await applicationPool.connect()
    try {
      await blocker.query('begin')
      await blocker.query("select device_id from uninstall_device_authorization_locks where device_id='device-it' for update")
      let completed = false
      const waitingRedeem = service.redeem({
        deviceId: 'device-it', installationId: 'install-it', code: issued.code, ipAddress: null,
      }).then(() => { completed = true }, () => { completed = true })
      await new Promise((resolve) => setTimeout(resolve, 100))
      assert.equal(completed, false)
      await blocker.query('commit')
      await Promise.race([
        waitingRedeem,
        new Promise<never>((_resolve, reject) => setTimeout(() => reject(new Error('POSTGRES_LOCK_WAIT_TIMEOUT')), 3_000)),
      ])
      assert.equal(completed, true)
    } finally {
      try { await blocker.query('rollback') } catch { /* transaction already completed */ }
      blocker.release()
    }
  } finally {
    if (applicationPool) await applicationPool.end()
    await administrationPool.query(`drop schema if exists "${schema}" cascade`)
    await administrationPool.end()
  }
})
