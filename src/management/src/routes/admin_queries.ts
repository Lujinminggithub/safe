import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { Pool } from 'pg'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'

interface PageQuery {
  cursor?: string
  limit?: string
  search?: string
  state?: string
  severity?: string
  type?: string
}

function page(query: PageQuery): { limit: number; offset: number } {
  const limit = query.limit === undefined ? 50 : Number(query.limit)
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('PAGE_LIMIT_INVALID')
  let offset = 0
  if (query.cursor) {
    try {
      const decoded = Buffer.from(query.cursor, 'base64url').toString('utf8')
      if (!/^\d{1,10}$/u.test(decoded)) throw new Error()
      offset = Number(decoded)
    } catch {
      throw new Error('PAGE_CURSOR_INVALID')
    }
  }
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 10_000_000) throw new Error('PAGE_CURSOR_INVALID')
  return { limit, offset }
}

function cursor(offset: number): string {
  return Buffer.from(String(offset), 'utf8').toString('base64url')
}

function searchTerm(value: string | undefined): string | null {
  if (value === undefined || value === '') return null
  if (value.length > 128 || /[\u0000-\u001f\u007f]/u.test(value)) throw new Error('SEARCH_INVALID')
  return `%${value.replace(/[\\%_]/gu, (character) => `\\${character}`)}%`
}

function paged<T>(rows: T[], limit: number, offset: number): { items: T[]; nextCursor: string | null; totalApproximate: null } {
  const hasMore = rows.length > limit
  return { items: hasMore ? rows.slice(0, limit) : rows, nextCursor: hasMore ? cursor(offset + limit) : null,
    totalApproximate: null }
}

export function registerAdminQueryRoutes(app: FastifyInstance, auth: AdminAuthService, pool: Pool): void {
  app.get('/api/v1/overview', async (request) => {
    await auth.requireReadPermission(request, 'device.read')
    const [devices, events, tasks] = await Promise.all([
      pool.query(`select state, count(*)::int as count from devices group by state`),
      pool.query(`select severity, count(*)::int as count from security_events
        where occurred_at > now() - interval '24 hours' group by severity`),
      pool.query(`select status, count(*)::int as count from remote_tasks group by status`),
    ])
    return { devices: devices.rows, events24h: events.rows, tasks: tasks.rows }
  })

  app.get('/api/v1/devices', async (request: FastifyRequest<{ Querystring: PageQuery }>) => {
    await auth.requireReadPermission(request, 'device.read')
    const paging = page(request.query)
    const search = searchTerm(request.query.search)
    const states = ['protected', 'protected_offline', 'attention', 'repair_required', 'maintenance']
    if (request.query.state && !states.includes(request.query.state)) throw new Error('DEVICE_STATE_INVALID')
    const result = await pool.query(`
      select d.id, d.name, d.state, d.agent_version, d.policy_generation, d.last_seen_at,
        (d.last_seen_at > now() - interval '2 minutes') as online,
        s.state as scan_state, s.progress as scan_progress
      from devices d
      left join lateral (
        select state, progress from scan_tasks where device_id = d.id order by updated_at desc limit 1
      ) s on true
      where ($1::text is null or d.name ilike $1 escape '\\' or d.id ilike $1 escape '\\')
        and ($2::text is null or d.state = $2)
      order by d.last_seen_at desc, d.id asc limit $3 offset $4
    `, [search, request.query.state ?? null, paging.limit + 1, paging.offset])
    return paged(result.rows.map((row) => ({
      id: row.id, name: row.name, state: row.state, online: row.online, agentVersion: row.agent_version,
      policyGeneration: Number(row.policy_generation), lastSeenAt: new Date(row.last_seen_at).toISOString(),
      scan: row.scan_state ? { state: row.scan_state, progress: row.scan_progress } : null,
    })), paging.limit, paging.offset)
  })

  app.get('/api/v1/devices/:deviceId', async (request: FastifyRequest<{ Params: { deviceId: string } }>) => {
    await auth.requireReadPermission(request, 'device.read')
    const device = await pool.query(`select id, name, installation_id, agent_version, operating_system, state, policy_generation,
      certificate_serial, last_seen_at, created_at from devices where id = $1`, [request.params.deviceId])
    if (!device.rows[0]) throw new Error('DEVICE_NOT_FOUND')
    const [health, events, scans] = await Promise.all([
      pool.query(`select state, policy_generation, payload, observed_at from device_health_samples
        where device_id = $1 order by observed_at desc limit 1`, [request.params.deviceId]),
      pool.query(`select sequence, event_type, severity, occurred_at, summary from security_events
        where device_id = $1 order by sequence desc limit 50`, [request.params.deviceId]),
      pool.query(`select id, scan_type, state, progress, checked_items, total_items, findings, updated_at
        from scan_tasks where device_id = $1 order by updated_at desc limit 20`, [request.params.deviceId]),
    ])
    return { device: device.rows[0], health: health.rows[0] ?? null, events: events.rows, scans: scans.rows }
  })

  app.get('/api/v1/events', async (request: FastifyRequest<{ Querystring: PageQuery }>) => {
    await auth.requireReadPermission(request, 'event.read')
    const paging = page(request.query)
    if (request.query.severity && !['info', 'low', 'medium', 'high', 'critical'].includes(request.query.severity)) {
      throw new Error('EVENT_SEVERITY_INVALID')
    }
    const result = await pool.query(`select e.id, e.device_id, d.name as device_name, e.sequence, e.event_type,
      e.severity, e.occurred_at, e.summary from security_events e join devices d on d.id = e.device_id
      where ($1::text is null or e.severity = $1) and ($2::text is null or e.event_type = $2)
      order by e.occurred_at desc, e.id desc limit $3 offset $4`,
      [request.query.severity ?? null, request.query.type ?? null, paging.limit + 1, paging.offset])
    return paged(result.rows, paging.limit, paging.offset)
  })

  app.get('/api/v1/tasks', async (request: FastifyRequest<{ Querystring: PageQuery }>) => {
    await auth.requireReadPermission(request, 'task.read')
    const paging = page(request.query)
    const result = await pool.query(`select t.id, t.device_id, d.name as device_name, t.type, t.status, t.expires_at,
      t.created_at, t.updated_at, t.result_json from remote_tasks t join devices d on d.id = t.device_id
      where ($1::text is null or t.status = $1) order by t.created_at desc, t.id desc limit $2 offset $3`,
      [request.query.state ?? null, paging.limit + 1, paging.offset])
    return paged(result.rows, paging.limit, paging.offset)
  })

  app.get('/api/v1/audit', async (request: FastifyRequest<{ Querystring: PageQuery }>) => {
    await auth.requireReadPermission(request, 'audit.read')
    const paging = page(request.query)
    const result = await pool.query(`select a.id, a.actor_id, u.username, a.action, a.target_type, a.target_id,
      a.outcome, a.details, a.ip_address, a.created_at from audit_log a
      left join admin_users u on u.id = a.actor_id order by a.id desc limit $1 offset $2`,
      [paging.limit + 1, paging.offset])
    return paged(result.rows, paging.limit, paging.offset)
  })

  app.get('/api/v1/policies', async (request: FastifyRequest<{ Querystring: PageQuery }>) => {
    await auth.requireReadPermission(request, 'policy.read')
    const paging = page(request.query)
    const result = await pool.query(`select id, generation, content_sha256, key_id, published_by, published_at
      from policy_versions order by generation desc limit $1 offset $2`, [paging.limit + 1, paging.offset])
    return paged(result.rows, paging.limit, paging.offset)
  })

  app.get('/api/v1/system/status', async (request) => {
    await auth.requireReadPermission(request, 'device.read')
    const database = await pool.query<{ time: Date | string }>('select now() as time')
    return { database: 'ready', databaseTime: new Date(database.rows[0]!.time).toISOString() }
  })
}
