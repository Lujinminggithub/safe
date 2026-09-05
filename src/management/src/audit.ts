import type { Pool } from 'pg'

interface AuditQueryable {
  query<T = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<{ rows: T[] }>
}

export interface AuditInput {
  actorId: string | null
  action: string
  targetType: string
  targetId: string | null
  outcome: 'success' | 'failed' | 'denied'
  details: Record<string, unknown>
  ipAddress: string | null
}

function boundedText(value: string | null, maximum: number, code: string, required = true): void {
  if (value === null) {
    if (required) throw new Error(code)
    return
  }
  if (typeof value !== 'string' || value.length < (required ? 1 : 0) || value.length > maximum ||
      /[\u0000-\u001f\u007f]/u.test(value)) throw new Error(code)
}

export class AuditRepository {
  private readonly pool: AuditQueryable

  constructor(pool: Pool | AuditQueryable) {
    this.pool = pool
  }

  async append(input: AuditInput): Promise<number> {
    boundedText(input.action, 128, 'AUDIT_ACTION_INVALID')
    boundedText(input.targetType, 128, 'AUDIT_TARGET_TYPE_INVALID')
    boundedText(input.targetId, 256, 'AUDIT_TARGET_ID_INVALID', false)
    boundedText(input.ipAddress, 128, 'AUDIT_IP_ADDRESS_INVALID', false)
    const encodedDetails = JSON.stringify(input.details)
    if (Buffer.byteLength(encodedDetails, 'utf8') > 64 * 1024) throw new Error('AUDIT_DETAILS_TOO_LARGE')
    const result = await this.pool.query<{ id: string }>(`
      insert into audit_log(actor_id, action, target_type, target_id, outcome, details, ip_address)
      values($1, $2, $3, $4, $5, $6::jsonb, $7)
      returning id
    `, [input.actorId, input.action, input.targetType, input.targetId, input.outcome, encodedDetails, input.ipAddress])
    const id = Number(result.rows[0]?.id)
    if (!Number.isSafeInteger(id) || id < 1) throw new Error('AUDIT_ID_INVALID')
    return id
  }
}
