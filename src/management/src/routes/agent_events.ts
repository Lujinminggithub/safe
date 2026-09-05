import { randomUUID } from 'node:crypto'
import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { Pool } from 'pg'
import type { AgentDeviceResolver } from './agent_policy.ts'

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical'])

interface EventInput {
  sequence?: unknown
  eventType?: unknown
  severity?: unknown
  occurredAt?: unknown
  summary?: unknown
  evidenceRef?: unknown
}

function validateEvent(value: EventInput): {
  sequence: number; eventType: string; severity: string; occurredAt: string;
  summary: Record<string, unknown>; evidenceRef: string | null
} {
  if (!Number.isSafeInteger(value.sequence) || Number(value.sequence) < 1 ||
      typeof value.eventType !== 'string' || !/^[a-z][a-z0-9._-]{0,127}$/u.test(value.eventType) ||
      typeof value.severity !== 'string' || !SEVERITIES.has(value.severity) ||
      typeof value.occurredAt !== 'string' || !Number.isFinite(Date.parse(value.occurredAt)) ||
      value.summary === null || typeof value.summary !== 'object' || Array.isArray(value.summary) ||
      (value.evidenceRef !== undefined && value.evidenceRef !== null &&
        (typeof value.evidenceRef !== 'string' || value.evidenceRef.length > 512))) throw new Error('AGENT_EVENT_INVALID')
  if (Buffer.byteLength(JSON.stringify(value.summary), 'utf8') > 64 * 1024) throw new Error('AGENT_EVENT_SUMMARY_TOO_LARGE')
  return {
    sequence: Number(value.sequence),
    eventType: value.eventType,
    severity: value.severity,
    occurredAt: new Date(value.occurredAt).toISOString(),
    summary: value.summary as Record<string, unknown>,
    evidenceRef: value.evidenceRef as string | null | undefined ?? null,
  }
}

export function registerAgentEventRoutes(app: FastifyInstance, pool: Pool, resolveDeviceId: AgentDeviceResolver): void {
  app.post('/api/v1/agent/events', async (
      request: FastifyRequest<{ Body: { events?: unknown } }>) => {
    const deviceId = await resolveDeviceId(request)
    const input = request.body?.events
    if (!Array.isArray(input) || input.length < 1 || input.length > 256) throw new Error('AGENT_EVENT_BATCH_INVALID')
    const events = input.map((event) => validateEvent(event as EventInput))
    const client = await pool.connect()
    let accepted = 0
    try {
      await client.query('begin')
      for (const event of events) {
        const id = randomUUID()
        const inserted = await client.query<{ id: string }>(`
          insert into security_events(id, device_id, sequence, event_type, severity, occurred_at, summary, evidence_ref)
          values($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
          on conflict(device_id, sequence) do nothing returning id
        `, [id, deviceId, event.sequence, event.eventType, event.severity, event.occurredAt,
          JSON.stringify(event.summary), event.evidenceRef])
        if (inserted.rows[0]?.id === id) accepted++
      }
      const sequences = await client.query<{ sequence: string }>(`
        select sequence from security_events where device_id = $1 order by sequence asc
      `, [deviceId])
      let acknowledgedThrough = 0
      for (const row of sequences.rows) {
        const sequence = Number(row.sequence)
        if (sequence !== acknowledgedThrough + 1) break
        acknowledgedThrough = sequence
      }
      await client.query('commit')
      return { accepted, acknowledgedThrough }
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  })
}
