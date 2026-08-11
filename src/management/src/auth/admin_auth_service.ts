import { randomUUID, timingSafeEqual } from 'node:crypto'
import type { FastifyRequest } from 'fastify'
import type { Pool, PoolClient } from 'pg'
import { AuditRepository } from '../audit.ts'
import { type AdminRole, type Permission, requirePermission } from './authorization.ts'
import { hashPassword, verifyPassword } from './passwords.ts'
import { createSessionCredentials, hashOpaqueToken } from './sessions.ts'
import { createTotpAuthUri, decryptTotpSecret, encryptTotpSecret, generateTotpSecret, verifyTotpToken } from './totp.ts'

const SESSION_COOKIE = 'ps_session'
const SESSION_DURATION_MS = 8 * 60 * 60 * 1000
const LOCKOUT_FAILURES = 5
const LOCKOUT_MS = 15 * 60 * 1000
const PENDING_TOTP_DURATION_MS = 10 * 60 * 1000
const MAX_PENDING_TOTP_ENROLLMENTS = 256

interface PendingTotpEnrollment {
  userId: string
  secretCiphertext: string
  expiresAtMs: number
}

export type AdminAuthTransactionClient = Pick<PoolClient, 'query' | 'release'>

export interface AdminAuthTransactionPool {
  connect(): Promise<AdminAuthTransactionClient>
}

export async function runAdminAuthTransaction<T>(pool: AdminAuthTransactionPool,
    operation: (client: AdminAuthTransactionClient) => Promise<T>): Promise<T> {
  const client = await pool.connect()
  let releaseError: Error | boolean | undefined
  try {
    await client.query('begin')
    const result = await operation(client)
    await client.query('commit')
    return result
  } catch (error) {
    try {
      await client.query('rollback')
    } catch (rollbackError) {
      releaseError = rollbackError instanceof Error ? rollbackError : true
    }
    throw error
  } finally {
    client.release(releaseError)
  }
}

export interface BootstrapState {
  mustChangePassword: boolean
  mustEnrollTotp: boolean
}

export interface AdminUserRow {
  id: string
  username: string
  password_hash: string
  totp_secret_ciphertext: string | null
  role: AdminRole
  status: 'active' | 'locked' | 'disabled'
  failed_login_count: number
  locked_until: Date | string | null
  must_change_password: boolean
  must_enroll_totp: boolean
}

export interface AdminSessionView {
  sessionId: string
  user: { id: string; username: string; role: AdminRole }
  bootstrap: BootstrapState
  bootstrapOnly: boolean
  csrfTokenHash: string
  expiresAt: string
}

export interface LoginResult {
  sessionToken: string
  csrfToken: string
  expiresAt: string
  user: { id: string; username: string; role: AdminRole }
  bootstrap: BootstrapState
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
  private readonly pendingTotp = new Map<string, PendingTotpEnrollment>()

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
             failed_login_count, locked_until, must_change_password, must_enroll_totp
      from admin_users where lower(username) = lower($1)
    `, [username])
    return result.rows[0] ?? null
  }

  private async recordFailure(user: AdminUserRow | null, username: string): Promise<never> {
    if (user) {
      const lockedUntil = new Date(this.now().getTime() + LOCKOUT_MS).toISOString()
      await this.pool.query<{
        failed_login_count: number
        status: AdminUserRow['status']
        locked_until: Date | string | null
      }>(`
        update admin_users set failed_login_count = failed_login_count + 1,
          status = case
            when status = 'disabled' then status
            when failed_login_count + 1 >= $2 then 'locked'
            else status
          end,
          locked_until = case
            when status = 'disabled' then locked_until
            when failed_login_count + 1 >= $2 then $3::timestamptz
            else locked_until
          end,
          updated_at = now()
        where id = $1
        returning failed_login_count, status, locked_until
      `, [user.id, LOCKOUT_FAILURES, lockedUntil])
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

  async login(input: { username: string; password: string; totp?: string; ipAddress: string | null }): Promise<LoginResult> {
    if (!/^[A-Za-z0-9._@-]{1,128}$/u.test(input.username) || typeof input.password !== 'string' ||
        input.password.length > 1024 || (input.totp !== undefined && input.totp !== '' &&
          !/^\d{6}$/u.test(input.totp))) throw new Error('AUTH_LOGIN_INPUT_INVALID')
    const user = await this.userByName(input.username)
    const passwordValid = await verifyPassword(user?.password_hash ?? this.dummyPasswordHash, input.password)
    if (!user || !passwordValid || user.status === 'disabled') {
      return this.recordFailure(user, input.username)
    }
    const lockedUntil = user.locked_until ? new Date(user.locked_until).getTime() : 0
    if (user.status === 'locked' && lockedUntil > this.now().getTime()) throw new Error('AUTH_ACCOUNT_LOCKED')
    const bootstrap = {
      mustChangePassword: user.must_change_password,
      mustEnrollTotp: user.must_enroll_totp,
    }
    const isBootstrap = bootstrap.mustChangePassword || bootstrap.mustEnrollTotp
    if (!isBootstrap) {
      if (!user.totp_secret_ciphertext || !input.totp) return this.recordFailure(user, input.username)
      const secret = decryptTotpSecret(user.totp_secret_ciphertext, this.masterKey)
      if (!await verifyTotpToken(secret, input.totp)) return this.recordFailure(user, input.username)
    }

    const credentials = createSessionCredentials()
    const sessionId = randomUUID()
    const expiresAt = new Date(this.now().getTime() + SESSION_DURATION_MS).toISOString()
    await runAdminAuthTransaction(this.pool, async (client) => {
      await client.query(`
        update admin_users set failed_login_count = 0, status = 'active', locked_until = null,
          last_login_at = $2, updated_at = now() where id = $1
      `, [user.id, this.now().toISOString()])
      await client.query(`
        insert into admin_sessions(id, user_id, token_hash, csrf_hash, ip_address, expires_at, bootstrap_only)
        values($1, $2, $3, $4, $5, $6, $7)
      `, [sessionId, user.id, credentials.sessionTokenHash, credentials.csrfTokenHash, input.ipAddress, expiresAt,
        isBootstrap])
    })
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
      bootstrap,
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
      must_change_password: boolean
      must_enroll_totp: boolean
      bootstrap_only: boolean
    }>(`
      select s.id as session_id, s.csrf_hash, s.expires_at, s.bootstrap_only,
             u.id as user_id, u.username, u.role, u.must_change_password, u.must_enroll_totp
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
      bootstrap: {
        mustChangePassword: row.must_change_password,
        mustEnrollTotp: row.must_enroll_totp,
      },
      bootstrapOnly: row.bootstrap_only,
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

  async requireBootstrapSession(request: FastifyRequest): Promise<AdminSessionView> {
    const session = await this.sessionFromRequest(request)
    this.requireCsrf(request, session)
    if (!session.bootstrap.mustChangePassword && !session.bootstrap.mustEnrollTotp) {
      throw new Error('AUTH_BOOTSTRAP_NOT_REQUIRED')
    }
    return session
  }

  async changeBootstrapPassword(request: FastifyRequest,
      input: { currentPassword: string; newPassword: string }): Promise<BootstrapState> {
    const session = await this.requireBootstrapSession(request)
    if (!session.bootstrap.mustChangePassword) throw new Error('AUTH_BOOTSTRAP_SEQUENCE_INVALID')
    const result = await this.pool.query<{ password_hash: string }>(
      'select password_hash from admin_users where id = $1', [session.user.id])
    const passwordHash = result.rows[0]?.password_hash
    if (!passwordHash || !await verifyPassword(passwordHash, input.currentPassword)) {
      throw new Error('AUTH_CURRENT_PASSWORD_INVALID')
    }
    if (input.newPassword === 'admin123') throw new Error('AUTH_BOOTSTRAP_PASSWORD_REUSE_INVALID')
    const newPasswordHash = await hashPassword(input.newPassword)
    const bootstrap = await runAdminAuthTransaction(this.pool, async (client) => {
      const updated = await client.query<{ must_change_password: boolean; must_enroll_totp: boolean }>(`
        update admin_users set password_hash = $2, must_change_password = false, updated_at = now()
        where id = $1 and must_change_password = true
        returning must_change_password, must_enroll_totp
      `, [session.user.id, newPasswordHash])
      const row = updated.rows[0]
      if (updated.rowCount !== 1 || !row) throw new Error('AUTH_BOOTSTRAP_SEQUENCE_INVALID')
      if (!row.must_change_password && !row.must_enroll_totp) {
        await client.query('delete from admin_sessions where user_id = $1', [session.user.id])
      }
      return { mustChangePassword: row.must_change_password, mustEnrollTotp: row.must_enroll_totp }
    })
    if (!bootstrap.mustChangePassword && !bootstrap.mustEnrollTotp) {
      this.removePendingTotpForUser(session.user.id)
    }
    return bootstrap
  }

  private removeExpiredPendingTotp(): void {
    const nowMs = this.now().getTime()
    for (const [sessionId, pending] of this.pendingTotp) {
      if (pending.expiresAtMs <= nowMs) this.pendingTotp.delete(sessionId)
    }
  }

  private removePendingTotpForUser(userId: string): void {
    for (const [sessionId, pending] of this.pendingTotp) {
      if (pending.userId === userId) this.pendingTotp.delete(sessionId)
    }
  }

  async startTotpEnrollment(request: FastifyRequest): Promise<{ secret: string; otpauthUri: string }> {
    const session = await this.requireBootstrapSession(request)
    if (session.bootstrap.mustChangePassword || !session.bootstrap.mustEnrollTotp) {
      throw new Error('AUTH_BOOTSTRAP_SEQUENCE_INVALID')
    }
    this.removeExpiredPendingTotp()
    if (!this.pendingTotp.has(session.sessionId) && this.pendingTotp.size >= MAX_PENDING_TOTP_ENROLLMENTS) {
      throw new Error('AUTH_TOTP_ENROLLMENT_CAPACITY_UNAVAILABLE')
    }
    const secret = generateTotpSecret()
    const secretCiphertext = encryptTotpSecret(secret, this.masterKey)
    this.pendingTotp.set(session.sessionId, {
      userId: session.user.id,
      secretCiphertext,
      expiresAtMs: this.now().getTime() + PENDING_TOTP_DURATION_MS,
    })
    return { secret, otpauthUri: createTotpAuthUri(secret, session.user.username) }
  }

  async confirmTotpEnrollment(request: FastifyRequest, token: string): Promise<void> {
    const session = await this.requireBootstrapSession(request)
    if (session.bootstrap.mustChangePassword || !session.bootstrap.mustEnrollTotp) {
      throw new Error('AUTH_BOOTSTRAP_SEQUENCE_INVALID')
    }
    this.removeExpiredPendingTotp()
    const pending = this.pendingTotp.get(session.sessionId)
    if (!pending || pending.userId !== session.user.id) throw new Error('AUTH_TOTP_ENROLLMENT_NOT_STARTED')
    const secret = decryptTotpSecret(pending.secretCiphertext, this.masterKey)
    if (!await verifyTotpToken(secret, token)) throw new Error('AUTH_TOTP_INVALID')

    await runAdminAuthTransaction(this.pool, async (client) => {
      const updated = await client.query(`
        update admin_users set totp_secret_ciphertext = $2, must_enroll_totp = false, updated_at = now()
        where id = $1 and must_change_password = false and must_enroll_totp = true
      `, [session.user.id, pending.secretCiphertext])
      if (updated.rowCount !== 1) throw new Error('AUTH_BOOTSTRAP_SEQUENCE_INVALID')
      await client.query('delete from admin_sessions where user_id = $1', [session.user.id])
    })
    this.removePendingTotpForUser(session.user.id)
  }

  async requireRequestPermission(request: FastifyRequest, permission: Permission): Promise<AdminSessionView> {
    const session = await this.sessionFromRequest(request)
    this.requireCsrf(request, session)
    if (session.bootstrapOnly || session.bootstrap.mustChangePassword || session.bootstrap.mustEnrollTotp) {
      throw new Error('AUTH_BOOTSTRAP_REQUIRED')
    }
    requirePermission(session.user.role, permission)
    return session
  }

  async requireReadPermission(request: FastifyRequest, permission: Permission): Promise<AdminSessionView> {
    const session = await this.sessionFromRequest(request)
    if (session.bootstrapOnly || session.bootstrap.mustChangePassword || session.bootstrap.mustEnrollTotp) {
      throw new Error('AUTH_BOOTSTRAP_REQUIRED')
    }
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
    this.pendingTotp.delete(session.sessionId)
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
