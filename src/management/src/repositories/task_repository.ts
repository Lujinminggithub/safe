import { randomUUID } from 'node:crypto'
import type { Pool } from 'pg'
import type { RemoteTaskType } from '../protocol.ts'

export interface CreateTaskInput {
  deviceId: string
  type: RemoteTaskType
  payload: Record<string, unknown>
  idempotencyKey: string
  expiresAt: string
  actorId: string | null
}

export interface CreatedTask {
  id: string
  created: boolean
}

export interface LeasedTask {
  id: string
  deviceId: string
  type: RemoteTaskType
  payload: Record<string, unknown>
  expiresAt: string
  createdAt: string
  requiredPolicyGeneration: number
}

export class TaskRepository {
  private readonly pool: Pool

  constructor(pool: Pool) {
    this.pool = pool
  }

  async create(input: CreateTaskInput): Promise<CreatedTask> {
    const id = randomUUID()
    const inserted = await this.pool.query<{ id: string }>(`
      insert into remote_tasks(id, device_id, type, payload, idempotency_key, expires_at, created_by)
      values($1, $2, $3, $4::jsonb, $5, $6, $7)
      on conflict(idempotency_key) do nothing
      returning id
    `, [id, input.deviceId, input.type, JSON.stringify(input.payload), input.idempotencyKey, input.expiresAt, input.actorId])
    if (inserted.rows[0]?.id === id) return { id, created: true }
    if (inserted.rows[0]) return { id: inserted.rows[0].id, created: false }
    const existing = await this.pool.query<{ id: string }>(
      'select id from remote_tasks where idempotency_key = $1', [input.idempotencyKey],
    )
    if (!existing.rows[0]) throw new Error('TASK_IDEMPOTENCY_CONFLICT')
    return { id: existing.rows[0].id, created: false }
  }

  async lease(deviceId: string, limit: number, now: string, leaseUntil: string): Promise<LeasedTask[]> {
    if (!Number.isInteger(limit) || limit < 1 || limit > 32) throw new Error('TASK_LEASE_LIMIT_INVALID')
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      const device = await client.query<{ policy_generation: string }>(
        'select policy_generation from devices where id = $1', [deviceId])
      if (!device.rows[0]) throw new Error('DEVICE_NOT_FOUND')
      const result = await client.query<{
        id: string
        device_id: string
        type: RemoteTaskType
        payload: Record<string, unknown>
        expires_at: Date | string
        created_at: Date | string
      }>(`
        update remote_tasks set status = 'leased', lease_until = $3, updated_at = $2
        where id in (
          select id from remote_tasks
          where device_id = $1 and expires_at > $2
            and (status = 'pending' or (status = 'leased' and lease_until < $2))
          order by created_at asc limit $4
        )
        returning id, device_id, type, payload, expires_at, created_at
      `, [deviceId, now, leaseUntil, limit])
      await client.query('commit')
      const generation = Number(device.rows[0].policy_generation)
      return result.rows.map((row) => ({
        id: row.id,
        deviceId: row.device_id,
        type: row.type,
        payload: row.payload,
        expiresAt: new Date(row.expires_at).toISOString(),
        createdAt: new Date(row.created_at).toISOString(),
        requiredPolicyGeneration: generation,
      }))
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  }

  async storeResult(input: { taskId: string; deviceId: string; status: 'succeeded' | 'failed';
      result: Record<string, unknown>; completedAt: string }): Promise<'stored' | 'duplicate'> {
    const encoded = JSON.stringify({ completedAt: input.completedAt, result: input.result })
    if (Buffer.byteLength(encoded, 'utf8') > 256 * 1024) throw new Error('TASK_RESULT_TOO_LARGE')
    const current = await this.pool.query<{ status: string; result_json: unknown }>(`
      select status, result_json from remote_tasks where id = $1 and device_id = $2
    `, [input.taskId, input.deviceId])
    const row = current.rows[0]
    if (!row) throw new Error('TASK_NOT_FOUND')
    if (row.status === 'succeeded' || row.status === 'failed') {
      if (JSON.stringify(row.result_json) === encoded) return 'duplicate'
      throw new Error('TASK_RESULT_CONFLICT')
    }
    if (!['pending', 'leased', 'running'].includes(row.status)) throw new Error('TASK_STATE_INVALID')
    const updated = await this.pool.query(`
      update remote_tasks set status = $1, result_json = $2::jsonb, lease_until = null, updated_at = $3
      where id = $4 and device_id = $5 and status in ('pending', 'leased', 'running')
    `, [input.status, encoded, input.completedAt, input.taskId, input.deviceId])
    if (updated.rowCount !== 1) throw new Error('TASK_RESULT_CONFLICT')
    return 'stored'
  }
}
