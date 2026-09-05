import type { Pool, PoolClient } from 'pg'
import { AuditRepository, type AuditInput } from '../audit.ts'

interface OutboxRow extends AuditInput {
  id: string
  attemptCount: number
  createdAt: Date | string
}

export interface DeploymentAuditOutboxHealth {
  state: 'ready' | 'degraded'
  pendingCount: number
  oldestAgeMs: number
  maximumAttempts: number
  lastError: string | null
}

export interface DeploymentAuditOutboxOptions {
  intervalMs?: number
  baseRetryMs?: number
  maxRetryMs?: number
  alertAfterMs?: number
  now?: () => Date
  setInterval?: (callback: () => void, milliseconds: number) => unknown
  clearInterval?: (timer: unknown) => void
  onDegraded?: (health: DeploymentAuditOutboxHealth) => void
}

export class DeploymentAuditOutboxConsumer {
  private readonly now: () => Date
  private readonly intervalMs: number
  private readonly baseRetryMs: number
  private readonly maxRetryMs: number
  private readonly alertAfterMs: number
  private readonly schedule: (callback: () => void, milliseconds: number) => unknown
  private readonly cancel: (timer: unknown) => void
  private readonly pool: Pool
  private readonly onDegraded: ((health: DeploymentAuditOutboxHealth) => void) | undefined
  private timer: unknown
  private running = false
  private lastError: string | null = null

  constructor(pool: Pool, options: DeploymentAuditOutboxOptions = {}) {
    this.pool = pool
    this.now = options.now ?? (() => new Date())
    this.intervalMs = options.intervalMs ?? 5_000
    this.baseRetryMs = options.baseRetryMs ?? 5_000
    this.maxRetryMs = options.maxRetryMs ?? 5 * 60_000
    this.alertAfterMs = options.alertAfterMs ?? 60_000
    this.schedule = options.setInterval ?? ((callback, milliseconds) => setInterval(callback, milliseconds).unref())
    this.cancel = options.clearInterval ?? ((timer) => clearInterval(timer as NodeJS.Timeout))
    this.onDegraded = options.onDegraded
  }

  start(): void {
    if (this.timer !== undefined) return
    this.timer = this.schedule(() => { void this.tick() }, this.intervalMs)
  }

  stop(): void {
    if (this.timer === undefined) return
    this.cancel(this.timer)
    this.timer = undefined
  }

  async drainOnce(): Promise<boolean> {
    let client: PoolClient | undefined
    let row: OutboxRow | undefined
    try {
      client = await this.pool.connect()
      await client.query('begin')
      const result = await client.query<OutboxRow>(`select id, actor_id as "actorId", action,
        target_type as "targetType", target_id as "targetId", outcome, details, ip_address as "ipAddress",
        attempt_count as "attemptCount", created_at as "createdAt"
        from deployment_audit_outbox where next_attempt_at <= $1
        order by next_attempt_at, created_at for update skip locked limit 1`, [this.now().toISOString()])
      row = result.rows[0]
      if (!row) { await client.query('commit'); return false }
      await new AuditRepository(client).append({ actorId: row.actorId, action: row.action,
        targetType: row.targetType, targetId: row.targetId, outcome: row.outcome,
        details: row.details, ipAddress: row.ipAddress })
      await client.query('delete from deployment_audit_outbox where id = $1', [row.id])
      await client.query('commit')
      this.lastError = null
      return true
    } catch (error) {
      await client?.query('rollback').catch(() => undefined)
      this.recordError(error)
      if (row && client) {
        const attemptCount = row.attemptCount + 1
        const exponent = Math.min(row.attemptCount, 30)
        const delay = Math.min(this.maxRetryMs, this.baseRetryMs * 2 ** exponent)
        try {
          await client.query(`update deployment_audit_outbox set attempt_count = $1, next_attempt_at = $2
            where id = $3`, [attemptCount, new Date(this.now().getTime() + delay).toISOString(), row.id])
        } catch (retryError) { this.recordError(retryError) }
      }
      return false
    } finally { client?.release() }
  }

  async health(): Promise<DeploymentAuditOutboxHealth> {
    const result = await this.pool.query<{ pendingCount: number | string; oldestCreatedAt: Date | string | null;
      maximumAttempts: number | string }>(`select count(*)::int as "pendingCount", min(created_at) as "oldestCreatedAt",
      coalesce(max(attempt_count), 0)::int as "maximumAttempts" from deployment_audit_outbox`)
    const row = result.rows[0]
    const pendingCount = Number(row?.pendingCount ?? 0)
    const maximumAttempts = Number(row?.maximumAttempts ?? 0)
    const oldest = row?.oldestCreatedAt ? new Date(row.oldestCreatedAt).getTime() : this.now().getTime()
    const oldestAgeMs = pendingCount > 0 ? Math.max(0, this.now().getTime() - oldest) : 0
    const health: DeploymentAuditOutboxHealth = {
      state: pendingCount > 0 && (oldestAgeMs >= this.alertAfterMs || maximumAttempts > 0) ? 'degraded' : 'ready',
      pendingCount, oldestAgeMs, maximumAttempts, lastError: this.lastError,
    }
    if (health.state === 'degraded') this.notifyDegraded(health)
    return health
  }

  private async tick(): Promise<void> {
    if (this.running) return
    this.running = true
    try {
      while (await this.drainOnce()) { /* drain all currently eligible rows */ }
      await this.health()
    } catch (error) {
      this.recordError(error)
      this.notifyDegraded({ state: 'degraded', pendingCount: 0, oldestAgeMs: 0,
        maximumAttempts: 0, lastError: this.lastError })
    } finally { this.running = false }
  }

  private recordError(error: unknown): void {
    this.lastError = (error instanceof Error ? error.message : 'AUDIT_OUTBOX_DELIVERY_FAILED').slice(0, 256)
  }

  private notifyDegraded(health: DeploymentAuditOutboxHealth): void {
    try { this.onDegraded?.(health) } catch { /* reporting must never stop delivery */ }
  }
}
