import { randomUUID } from 'node:crypto'
import type { Pool } from 'pg'

export type DeviceState = 'protected' | 'protected_offline' | 'attention' | 'repair_required' | 'maintenance'

export interface DeviceHealthInput {
  id: string
  name: string
  agentVersion: string
  state: DeviceState
  policyGeneration: number
  observedAt: string
  payload?: Record<string, unknown>
}

export interface DeviceRecord {
  id: string
  name: string
  agentVersion: string
  state: DeviceState
  policyGeneration: number
  lastSeenAt: string
}

export class DeviceRepository {
  private readonly pool: Pool

  constructor(pool: Pool) {
    this.pool = pool
  }

  async upsertHealth(input: DeviceHealthInput): Promise<void> {
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      await client.query(`
        insert into devices(id, name, agent_version, state, policy_generation, last_seen_at)
        values($1, $2, $3, $4, $5, $6)
        on conflict(id) do update set
          name = excluded.name,
          agent_version = excluded.agent_version,
          state = excluded.state,
          policy_generation = excluded.policy_generation,
          last_seen_at = excluded.last_seen_at,
          updated_at = now()
      `, [input.id, input.name, input.agentVersion, input.state, input.policyGeneration, input.observedAt])
      await client.query(`
        insert into device_health_samples(id, device_id, state, policy_generation, payload, observed_at)
        values($1, $2, $3, $4, $5::jsonb, $6)
      `, [randomUUID(), input.id, input.state, input.policyGeneration, JSON.stringify(input.payload ?? {}), input.observedAt])
      await client.query('commit')
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  }

  async findById(id: string): Promise<DeviceRecord | null> {
    const result = await this.pool.query<{
      id: string
      name: string
      agent_version: string
      state: DeviceState
      policy_generation: string
      last_seen_at: Date | string
    }>(`
      select id, name, agent_version, state, policy_generation, last_seen_at
      from devices where id = $1
    `, [id])
    const row = result.rows[0]
    if (!row) return null
    return {
      id: row.id,
      name: row.name,
      agentVersion: row.agent_version,
      state: row.state,
      policyGeneration: Number(row.policy_generation),
      lastSeenAt: new Date(row.last_seen_at).toISOString(),
    }
  }
}
