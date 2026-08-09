import { randomUUID, timingSafeEqual } from 'node:crypto'
import type { FastifyRequest } from 'fastify'
import type { Pool } from 'pg'
import { AuditRepository } from '../audit.ts'
import { type AdminRole, type Permission, requirePermission } from './authorization.ts'
import { hashPassword, verifyPassword } from './passwords.ts'
import { createSessionCredentials, hashOpaqueToken } from './sessions.ts'
import { decryptTotpSecret, verifyTotpToken } from './totp.ts'

const SESSION_COOKIE = 'ps_session'
const SESSION_DURATION_MS = 8 * 60 * 60 * 1000
const LOCKOUT_FAILURES = 5
const LOCKOUT_MS = 15 * 60 * 1000

interface AdminUserRow {
  id: string
  username: string
  password_hash: string
  totp_secret_ciphertext: string | null
  role: AdminRole
  status: 'active' | 'locked' | 'disabled'
  failed_login_count: number
  locked_until: Date | string | null
}

export interface AdminSessionView {
  sessionId: string
  user: { id: string; username: string; role: AdminRole }
  csrfTokenHash: string
  expiresAt: string
}

export interface LoginResult {
  sessionToken: string
  csrfToken: string
  expiresAt: string
  user: { id: string; username: string; role: AdminRole }
}

export interface AdminAuthServiceOptions {
  pool: Pool
  masterKey: Buffer
  secureCookies: boolean
  now?: () => Date
}

export class AdminAuthService {
  readonly secureCookies: boolean
  readonly sessionCookieName = SESSION_COOKIE
  private readonly pool: Pool
  private readonly masterKey: Buffer
  private readonly dummyPasswordHash: string
  private readonly now: () => Date
  private readonly audit: AuditRepository

  private constructor(options: AdminAuthServiceOptions, dummyPasswordHash: string) {
    this.pool = options.pool
    this.masterKey = options.masterKey
    this.secureCookies = options.secureCookies
    this.now = options.now ?? (() => new Date())
    this.dummyPasswordHash = dummyPasswordHash
    this.audit = new AuditRepository(options.pool)
  }

  static async create(options: AdminAuthServiceOptions): Promise<AdminAuthService> {
    return new AdminAuthService(options, await hashPassword('PersonalSafer Dummy Password 2026!'))
  }

  private async userByName(username: string): Promise<AdminUserRow | null> {
    const result = await this.pool.query<AdminUserRow>(`
      select id, username, password_hash, totp_secret_ciphertext, role, status,
             failed_login_count, locked_until
      from admin_users where lower(username) = lower($1)
    `, [username])
    return result.rows[0] ?? null
  }

  private async recordFailure(user: AdminUserRow | null, username: string): Promise<never> {
    if (user) {
      const failures = Number(user.failed_login_count) + 1
      const lockedUntil = failures >= LOCKOUT_FAILURES ? new Date(this.now().getTime() + LOCKOUT_MS).toISOString() : null
      await this.pool.query(`
        update admin_users set failed_login_count = $2,
          status = case when $3::timestamptz is null then status else 'locked' end,
          locked_until = coalesce($3::timestamptz, locked_until), updated_at = now()
        where id = $1
      `, [user.id, failures, lockedUntil])
    }
    await this.audit.append({
      actorId: user?.id ?? null,
      action: 'auth.login',
      targetType: 'admin_user',
      targetId: user?.id ?? username.slice(0, 128),
      outcome: 'failed',
      details: {},
      ipAddress: null,
    })
    throw new Error('AUTH_INVALID_CREDENTIALS')
  }

  async login(input: { username: string; password: string; totp: string; ipAddress: string | null }): Promise<LoginResult> {
    if (!/^[A-Za-z0-9._@-]{1,128}$/u.test(input.username) || typeof input.password !== 'string' ||
        input.password.length > 1024 || !/^\d{6}$/u.test(input.totp)) throw new Error('AUTH_LOGIN_INPUT_INVALID')
    const user = await this.userByName(input.username)
    const passwordValid = await verifyPassword(user?.password_hash ?? this.dummyPasswordHash, input.password)
    if (!user || !passwordValid || user.status === 'disabled' || !user.totp_secret_ciphertext) {
      return this.recordFailure(user, input.username)
    }
    const lockedUntil = user.locked_until ? new Date(user.locked_until).getTime() : 0
    if (user.status === 'locked' && lockedUntil > this.now().getTime()) throw new Error('AUTH_ACCOUNT_LOCKED')
    const secret = decryptTotpSecret(user.totp_secret_ciphertext, this.masterKey)
    if (!await verifyTotpToken(secret, input.totp)) return this.recordFailure(user, input.username)

    const credentials = createSessionCredentials()
    const sessionId = randomUUID()
    const expiresAt = new Date(this.now().getTime() + SESSION_DURATION_MS).toISOString()
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      await client.query(`
        update admin_users set failed_login_count = 0, status = 'active', locked_until = null,
          last_login_at = $2, updated_at = now() where id = $1
      `, [user.id, this.now().toISOString()])
      await client.query(`
        insert into admin_sessions(id, user_id, token_hash, csrf_hash, ip_address, expires_at)
        values($1, $2, $3, $4, $5, $6)
      `, [sessionId, user.id, credentials.sessionTokenHash, credentials.csrfTokenHash, input.ipAddress, expiresAt])
      await client.query('commit')
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
    await this.audit.append({
      actorId: user.id,
      action: 'auth.login',
      targetType: 'admin_user',
      targetId: user.id,
      outcome: 'success',
      details: {},
      ipAddress: input.ipAddress,
    })
    return {
      sessionToken: credentials.sessionToken,
      csrfToken: credentials.csrfToken,
      expiresAt,
      user: { id: user.id, username: user.username, role: user.role },
    }
  }

  async sessionFromRequest(request: FastifyRequest): Promise<AdminSessionView> {
    const token = request.cookies[SESSION_COOKIE]
    if (!token) throw new Error('AUTH_SESSION_REQUIRED')
    let tokenHash: string
    try {
      tokenHash = hashOpaqueToken(token)
    } catch {
      throw new Error('AUTH_SESSION_INVALID')
    }
    const result = await this.pool.query<{
      session_id: string
      csrf_hash: string
      expires_at: Date | string
      user_id: string
      username: string
      role: AdminRole
    }>(`
      select s.id as session_id, s.csrf_hash, s.expires_at,
             u.id as user_id, u.username, u.role
      from admin_sessions s join admin_users u on u.id = s.user_id
      where s.token_hash = $1 and s.expires_at > $2 and u.status = 'active'
    `, [tokenHash, this.now().toISOString()])
    const row = result.rows[0]
    if (!row) throw new Error('AUTH_SESSION_INVALID')
    return {
      sessionId: row.session_id,
      csrfTokenHash: row.csrf_hash,
      expiresAt: new Date(row.expires_at).toISOString(),
      user: { id: row.user_id, username: row.username, role: row.role },
    }
  }

  private requireCsrf(request: FastifyRequest, session: AdminSessionView): void {
    const token = request.headers['x-csrf-token']
    if (typeof token !== 'string') throw new Error('AUTH_CSRF_INVALID')
    let actual: Buffer
    try {
      actual = Buffer.from(hashOpaqueToken(token), 'hex')
    } catch {
      throw new Error('AUTH_CSRF_INVALID')
    }
    const expected = Buffer.from(session.csrfTokenHash, 'hex')
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) throw new Error('AUTH_CSRF_INVALID')
  }

  async requireRequestPermission(request: FastifyRequest, permission: Permission): Promise<AdminSessionView> {
    const session = await this.sessionFromRequest(request)
    this.requireCsrf(request, session)
    requirePermission(session.user.role, permission)
    return session
  }

  async requireReadPermission(request: FastifyRequest, permission: Permission): Promise<AdminSessionView> {
    const session = await this.sessionFromRequest(request)
    requirePermission(session.user.role, permission)
    return session
  }

  async refreshSession(request: FastifyRequest): Promise<{ session: AdminSessionView; csrfToken: string }> {
    const session = await this.sessionFromRequest(request)
    const credentials = createSessionCredentials()
    await this.pool.query('update admin_sessions set csrf_hash = $1, last_seen_at = $2 where id = $3',
      [credentials.csrfTokenHash, this.now().toISOString(), session.sessionId])
    return {
      session: { ...session, csrfTokenHash: credentials.csrfTokenHash },
      csrfToken: credentials.csrfToken,
    }
  }

  async logout(request: FastifyRequest): Promise<void> {
    const session = await this.sessionFromRequest(request)
    this.requireCsrf(request, session)
    await this.pool.query('delete from admin_sessions where id = $1', [session.sessionId])
    await this.audit.append({
      actorId: session.user.id,
      action: 'auth.logout',
      targetType: 'admin_session',
      targetId: session.sessionId,
      outcome: 'success',
      details: {},
      ipAddress: request.ip,
    })
  }
}
