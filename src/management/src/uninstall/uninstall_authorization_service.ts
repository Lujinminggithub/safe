import { createHmac, randomInt, randomUUID, timingSafeEqual } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import { runAdminAuthTransaction } from '../auth/admin_auth_service.ts'
import { type UninstallTicket, type UninstallTicketPayload, UninstallTicketSigner } from './uninstall_ticket_signer.ts'

const AUTHORIZATION_DURATION_MS = 10 * 60_000
const TICKET_DURATION_MS = 2 * 60_000
const LOCK_DURATION_MS = 15 * 60_000
const MAX_FAILURES = 5
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u

type QueryClient = Pick<PoolClient, 'query'>

interface AuthorizationRow {
  id: string
  code_hash: string
  expires_at: Date | string
  used_at: Date | string | null
}

interface DeviceAuthorizationLockRow {
  failed_attempts: number
  locked_until: Date | string | null
}

export interface UninstallAuthorizationServiceOptions {
  pool: Pool
  tenantId: string
  codeHmacKey: Buffer
  ticketSigner: UninstallTicketSigner
  now?: () => Date
}

export interface IssueUninstallAuthorizationInput {
  deviceId: string
  installationId: string
  reason: string
  actorId: string
  ipAddress: string | null
}

export interface RedeemUninstallAuthorizationInput {
  deviceId: string
  installationId: string
  code: string
  ipAddress: string | null
}

type RedeemResult = { ticket: UninstallTicket } | { error: 'UNINSTALL_AUTHORIZATION_REJECTED' | 'UNINSTALL_AUTHORIZATION_LOCKED' }

function requireIdentifier(value: string, code: string): void {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) throw new Error(code)
}

function safeFingerprintEqual(expected: string, actual: string): boolean {
  if (!/^[a-f0-9]{64}$/u.test(expected) || !/^[a-f0-9]{64}$/u.test(actual)) return false
  return timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(actual, 'hex'))
}

async function appendAudit(client: QueryClient, input: {
  actorId: string | null
  action: string
  targetId: string | null
  outcome: 'success' | 'failed' | 'denied'
  details: Record<string, unknown>
  ipAddress: string | null
}): Promise<void> {
  await client.query(`
    insert into audit_log(actor_id, action, target_type, target_id, outcome, details, ip_address)
    values($1, $2, 'uninstall_authorization', $3, $4, $5::jsonb, $6)
  `, [input.actorId, input.action, input.targetId, input.outcome, JSON.stringify(input.details), input.ipAddress])
}

export class UninstallAuthorizationService {
  private readonly pool: Pool
  private readonly tenantId: string
  private readonly codeHmacKey: Buffer
  private readonly ticketSigner: UninstallTicketSigner
  private readonly now: () => Date

  constructor(options: UninstallAuthorizationServiceOptions) {
    requireIdentifier(options.tenantId, 'UNINSTALL_TENANT_ID_INVALID')
    if (!Buffer.isBuffer(options.codeHmacKey) || options.codeHmacKey.length < 32) {
      throw new Error('UNINSTALL_CODE_HMAC_KEY_INVALID')
    }
    this.pool = options.pool
    this.tenantId = options.tenantId
    this.codeHmacKey = Buffer.from(options.codeHmacKey)
    this.ticketSigner = options.ticketSigner
    this.now = options.now ?? (() => new Date())
  }

  private fingerprint(authorizationId: string, code: string): string {
    return createHmac('sha256', this.codeHmacKey)
      .update('personalsafer:uninstall-code:v1\0', 'utf8')
      .update(this.tenantId, 'utf8')
      .update('\0', 'utf8')
      .update(authorizationId, 'utf8')
      .update('\0', 'utf8')
      .update(code, 'utf8')
      .digest('hex')
  }

  async issue(input: IssueUninstallAuthorizationInput): Promise<{
    authorizationId: string
    code: string
    expiresAt: string
  }> {
    requireIdentifier(input.deviceId, 'UNINSTALL_DEVICE_ID_INVALID')
    requireIdentifier(input.installationId, 'UNINSTALL_INSTALLATION_ID_INVALID')
    requireIdentifier(input.actorId, 'UNINSTALL_ACTOR_ID_INVALID')
    const reason = typeof input.reason === 'string' ? input.reason.trim() : ''
    if (reason.length < 1 || reason.length > 512 || /[\u0000-\u001f\u007f]/u.test(reason)) {
      throw new Error('UNINSTALL_REASON_INVALID')
    }
    const now = this.now()
    const expiresAt = new Date(now.getTime() + AUTHORIZATION_DURATION_MS).toISOString()
    const authorizationId = randomUUID()
    const code = randomInt(0, 100_000_000).toString().padStart(8, '0')
    const codeHash = this.fingerprint(authorizationId, code)

    await runAdminAuthTransaction(this.pool, async (client) => {
      const device = await client.query<{ installation_id: string | null }>(
        'select installation_id from devices where id = $1 for update', [input.deviceId])
      if (!device.rows[0]) throw new Error('UNINSTALL_DEVICE_NOT_FOUND')
      if (device.rows[0].installation_id !== input.installationId) {
        throw new Error('UNINSTALL_INSTALLATION_MISMATCH')
      }
      await client.query(`
        update uninstall_authorizations set expires_at = $3
        where device_id = $1 and installation_id = $2 and used_at is null and expires_at > $3
      `, [input.deviceId, input.installationId, now.toISOString()])
      await client.query(`
        insert into uninstall_authorizations(
          id, code_hash, device_id, installation_id, expires_at, created_by, reason, created_at)
        values($1, $2, $3, $4, $5, $6, $7, $8)
      `, [authorizationId, codeHash, input.deviceId, input.installationId, expiresAt, input.actorId, reason,
        now.toISOString()])
      await appendAudit(client, {
        actorId: input.actorId,
        action: 'uninstall.authorization.issue',
        targetId: authorizationId,
        outcome: 'success',
        details: { tenantId: this.tenantId, deviceId: input.deviceId, installationId: input.installationId, expiresAt },
        ipAddress: input.ipAddress,
      })
    })
    return { authorizationId, code, expiresAt }
  }

  async redeem(input: RedeemUninstallAuthorizationInput): Promise<UninstallTicket> {
    requireIdentifier(input.deviceId, 'UNINSTALL_DEVICE_ID_INVALID')
    requireIdentifier(input.installationId, 'UNINSTALL_INSTALLATION_ID_INVALID')
    if (typeof input.code !== 'string' || !/^\d{8}$/u.test(input.code)) throw new Error('UNINSTALL_CODE_INVALID')
    const now = this.now()
    const nowIso = now.toISOString()
    const result = await runAdminAuthTransaction(this.pool, async (client): Promise<RedeemResult> => {
      await client.query(`
        insert into uninstall_device_authorization_locks(device_id, failed_attempts, updated_at)
        values($1, 0, $2)
        on conflict (device_id) do nothing
      `, [input.deviceId, nowIso])
      const deviceLockResult = await client.query<DeviceAuthorizationLockRow>(`
        select failed_attempts, locked_until from uninstall_device_authorization_locks
        where device_id = $1 for update
      `, [input.deviceId])
      let deviceLock = deviceLockResult.rows[0]
      if (!deviceLock) throw new Error('UNINSTALL_DEVICE_NOT_FOUND')
      const deviceLockedUntilMs = deviceLock.locked_until ? new Date(deviceLock.locked_until).getTime() : 0
      if (deviceLock.locked_until && deviceLockedUntilMs <= now.getTime()) {
        await client.query(`
          update uninstall_device_authorization_locks
          set failed_attempts = 0, locked_until = null, updated_at = $2
          where device_id = $1
        `, [input.deviceId, nowIso])
        deviceLock = { failed_attempts: 0, locked_until: null }
      } else if (deviceLockedUntilMs > now.getTime()) {
        return { error: 'UNINSTALL_AUTHORIZATION_LOCKED' }
      }

      const recordDeviceFailure = async (authorizationId: string | null,
          failureOutcome: 'invalid' | 'expired' | 'used'): Promise<RedeemResult> => {
        const lockedUntil = new Date(now.getTime() + LOCK_DURATION_MS).toISOString()
        const updated = await client.query<DeviceAuthorizationLockRow>(`
          update uninstall_device_authorization_locks
          set failed_attempts = failed_attempts + 1,
              locked_until = case when failed_attempts + 1 >= $2 then $3::timestamptz else null end,
              updated_at = $4
          where device_id = $1
          returning failed_attempts, locked_until
        `, [input.deviceId, MAX_FAILURES, lockedUntil, nowIso])
        const locked = (updated.rows[0]?.failed_attempts ?? MAX_FAILURES) >= MAX_FAILURES
        await appendAudit(client, { actorId: null, action: 'uninstall.authorization.failure',
          targetId: authorizationId, outcome: 'failed',
          details: { deviceId: input.deviceId, installationId: input.installationId, outcome: failureOutcome },
          ipAddress: input.ipAddress })
        if (locked) {
          await appendAudit(client, { actorId: null, action: 'uninstall.authorization.lock',
            targetId: authorizationId, outcome: 'denied', details: { deviceId: input.deviceId, lockedUntil },
            ipAddress: input.ipAddress })
        }
        return { error: locked ? 'UNINSTALL_AUTHORIZATION_LOCKED' : 'UNINSTALL_AUTHORIZATION_REJECTED' }
      }

      const selected = await client.query<AuthorizationRow>(`
        select id, code_hash, expires_at, used_at
        from uninstall_authorizations
        where device_id = $1 and installation_id = $2
        order by expires_at desc, created_at desc limit 1 for update
      `, [input.deviceId, input.installationId])
      const authorization = selected.rows[0]
      if (!authorization) {
        await client.query(`
          insert into uninstall_authorization_attempts(authorization_id, device_id, outcome, attempted_at)
          values(null, $1, 'invalid', $2)
        `, [input.deviceId, nowIso])
        return recordDeviceFailure(null, 'invalid')
      }

      const expiresAtMs = new Date(authorization.expires_at).getTime()
      let outcome: 'expired' | 'used' | null = null
      if (authorization.used_at) outcome = 'used'
      else if (!Number.isFinite(expiresAtMs) || expiresAtMs <= now.getTime()) outcome = 'expired'
      if (outcome) {
        await client.query(`
          insert into uninstall_authorization_attempts(authorization_id, device_id, outcome, attempted_at)
          values($1, $2, $3, $4)
        `, [authorization.id, input.deviceId, outcome, nowIso])
        return recordDeviceFailure(authorization.id, outcome)
      }

      const actualHash = this.fingerprint(authorization.id, input.code)
      if (!safeFingerprintEqual(authorization.code_hash, actualHash)) {
        await client.query(`
          update uninstall_authorizations
          set failed_attempts = failed_attempts + 1
          where id = $1 and used_at is null
        `, [authorization.id])
        await client.query(`
          insert into uninstall_authorization_attempts(authorization_id, device_id, outcome, attempted_at)
          values($1, $2, 'invalid', $3)
        `, [authorization.id, input.deviceId, nowIso])
        return recordDeviceFailure(authorization.id, 'invalid')
      }

      const ticketExpiresAt = new Date(Math.min(expiresAtMs, now.getTime() + TICKET_DURATION_MS)).toISOString()
      const payload: UninstallTicketPayload = {
        version: 1,
        authorizationId: authorization.id,
        tenantId: this.tenantId,
        deviceId: input.deviceId,
        installationId: input.installationId,
        scope: 'product_uninstall',
        issuedAt: nowIso,
        expiresAt: ticketExpiresAt,
        nonce: this.ticketSigner.createNonce(),
      }
      const ticket = this.ticketSigner.sign(payload)
      const consumed = await client.query(`
        update uninstall_authorizations set used_at = $2
        where id = $1 and used_at is null and expires_at > $2
        returning id
      `, [authorization.id, nowIso])
      if (consumed.rowCount !== 1) return { error: 'UNINSTALL_AUTHORIZATION_REJECTED' }
      await client.query(`
        update uninstall_device_authorization_locks
        set failed_attempts = 0, locked_until = null, updated_at = $2
        where device_id = $1
      `, [input.deviceId, nowIso])
      await client.query(`
        insert into uninstall_authorization_attempts(authorization_id, device_id, outcome, attempted_at)
        values($1, $2, 'success', $3)
      `, [authorization.id, input.deviceId, nowIso])
      await appendAudit(client, { actorId: null, action: 'uninstall.authorization.redeem',
        targetId: authorization.id, outcome: 'success',
        details: { tenantId: this.tenantId, deviceId: input.deviceId, installationId: input.installationId },
        ipAddress: input.ipAddress })
      return { ticket }
    })
    if ('error' in result) throw new Error(result.error)
    return result.ticket
  }
}
