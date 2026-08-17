import assert from 'node:assert/strict'
import test from 'node:test'
import { DeploymentAuditOutboxConsumer } from '../src/audit/deployment_audit_outbox.ts'

interface Row { id: string; attemptCount: number }

function fixture(options: { failAudit?: boolean } = {}) {
  const row: Row = { id: 'outbox-1', attemptCount: 0 }
  const calls: string[] = []
  let pending = true
  const client = {
    async query(sql: string, values: unknown[] = []) {
      calls.push(sql.trim().split(/\s+/u).slice(0, 3).join(' ').toLowerCase())
      if (/^select id,/iu.test(sql)) return { rows: pending ? [{ id: row.id, actorId: null,
        action: 'deployment_package.download', targetType: 'enrollment_token', targetId: 'token-1',
        outcome: 'success', details: { result: 'success' }, ipAddress: null,
        attemptCount: row.attemptCount, createdAt: new Date('2026-08-14T00:00:00Z') }] : [] }
      if (/insert into audit_log/iu.test(sql)) {
        if (options.failAudit) throw new Error('audit unavailable')
        return { rows: [{ id: '7' }] }
      }
      if (/delete from deployment_audit_outbox/iu.test(sql)) { pending = false; return { rows: [] } }
      if (/update deployment_audit_outbox/iu.test(sql)) { row.attemptCount = Number(values[0]); return { rows: [] } }
      return { rows: [] }
    },
    release() { calls.push('release') },
  }
  return { row, calls, isPending: () => pending, pool: {
    async connect() { return client },
    async query(sql: string) {
      if (/count\(\*\)/iu.test(sql)) return { rows: [{ pendingCount: pending ? 1 : 0,
        oldestCreatedAt: pending ? new Date('2026-08-14T00:00:00Z') : null,
        maximumAttempts: pending ? row.attemptCount : 0 }] }
      return { rows: [] }
    },
  } }
}

test('consumer appends the audit and deletes the outbox row in one transaction', async () => {
  const f = fixture()
  const consumer = new DeploymentAuditOutboxConsumer(f.pool as never, { now: () => new Date('2026-08-14T00:01:00Z') })
  assert.equal(await consumer.drainOnce(), true)
  assert.equal(f.isPending(), false)
  assert.deepEqual(f.calls.slice(0, 5), ['begin', 'select id, actor_id', 'insert into audit_log(actor_id,',
    'delete from deployment_audit_outbox', 'commit'])
})

test('consumer rolls back and schedules bounded exponential retry when audit append fails', async () => {
  const f = fixture({ failAudit: true })
  const consumer = new DeploymentAuditOutboxConsumer(f.pool as never, {
    now: () => new Date('2026-08-14T00:01:00Z'), baseRetryMs: 1_000, maxRetryMs: 5_000,
  })
  assert.equal(await consumer.drainOnce(), false)
  assert.equal(f.isPending(), true)
  assert.equal(f.row.attemptCount, 1)
  assert.ok(f.calls.includes('rollback'))
  assert.ok(f.calls.includes('update deployment_audit_outbox set'))
})

test('health degrades on backlog and lifecycle starts and stops exactly one timer', async () => {
  const f = fixture()
  const scheduled: Array<() => void> = []
  let cleared = 0
  const consumer = new DeploymentAuditOutboxConsumer(f.pool as never, {
    now: () => new Date('2026-08-14T00:10:00Z'), alertAfterMs: 60_000,
    setInterval: (callback) => { scheduled.push(callback); return callback },
    clearInterval: () => { cleared += 1 },
  })
  consumer.start(); consumer.start()
  assert.equal(scheduled.length, 1)
  const health = await consumer.health()
  assert.equal(health.state, 'degraded')
  assert.equal(health.pendingCount, 1)
  assert.equal(health.oldestAgeMs, 600_000)
  consumer.stop(); consumer.stop()
  assert.equal(cleared, 1)
})

test('timer contains database disconnects and processes rows after recovery without unhandled rejection', async () => {
  const f = fixture(); let unavailable = true; const scheduled: Array<() => void> = []; const warnings: unknown[] = []
  const pool = { ...f.pool, async connect() { if (unavailable) throw new Error('database disconnected')
    return f.pool.connect() }, async query(sql: string) { if (unavailable) throw new Error('health disconnected')
    return f.pool.query(sql) } }
  const consumer = new DeploymentAuditOutboxConsumer(pool as never, {
    setInterval: (callback) => { scheduled.push(callback); return callback }, clearInterval: () => {},
    onDegraded: (health) => warnings.push(health),
  })
  consumer.start(); scheduled[0]!(); await new Promise((resolve) => setImmediate(resolve))
  assert.equal(warnings.length, 1)
  unavailable = false; scheduled[0]!(); await new Promise((resolve) => setImmediate(resolve))
  assert.equal(f.isPending(), false)
  consumer.stop()
})

test('throwing degraded callback cannot reject health or stop later timer recovery', async () => {
  const f = fixture(); const scheduled: Array<() => void> = []; let throws = 0
  const consumer = new DeploymentAuditOutboxConsumer(f.pool as never, {
    now: () => new Date('2026-08-14T00:10:00Z'), alertAfterMs: 1,
    setInterval: (callback) => { scheduled.push(callback); return callback }, clearInterval: () => {},
    onDegraded: () => { throws += 1; throw new Error('warning sink failed') },
  })
  assert.equal((await consumer.health()).state, 'degraded')
  consumer.start(); scheduled[0]!(); await new Promise((resolve) => setImmediate(resolve))
  assert.equal(f.isPending(), false); assert.ok(throws >= 1)
  consumer.stop()
})
