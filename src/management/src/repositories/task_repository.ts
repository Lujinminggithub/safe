import { randomUUID } from 'node:crypto'
import type { Pool } from 'pg'
import type { RemoteTaskType } from '../protocol.js'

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
}
