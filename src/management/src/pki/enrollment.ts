import { createHash, randomBytes, randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import type { DeviceCertificateAuthority, IssuedDeviceCertificate } from './certificate_authority.ts'

const TOKEN_BYTES = 32
const MAX_TOKEN_LIFETIME_MS = 24 * 60 * 60 * 1000

export interface EnrollmentServiceOptions {
  now?: () => Date
}

export interface EnrollmentResult extends IssuedDeviceCertificate {
  deviceId: string
  caCertificatePem: string
}

function tokenHash(token: string): string {
  if (typeof token !== 'string' || token.length < 32 || token.length > 256 || !/^[A-Za-z0-9_-]+$/u.test(token)) {
    throw new Error('ENROLLMENT_TOKEN_INVALID')
  }
  return createHash('sha256').update(token, 'utf8').digest('hex')
}

function bounded(value: string, minimum: number, maximum: number, pattern: RegExp, code: string): void {
  if (typeof value !== 'string' || value.length < minimum || value.length > maximum || !pattern.test(value)) {
    throw new Error(code)
  }
}

function validateMetadata(input: { installId: string; deviceName?: string; agentVersion?: string }): void {
  bounded(input.installId, 3, 128, /^[A-Za-z0-9._:-]+$/u, 'ENROLLMENT_INSTALL_ID_INVALID')
  if (input.deviceName !== undefined) bounded(input.deviceName, 1, 128, /^[^\u0000-\u001f\u007f]+$/u,
    'ENROLLMENT_DEVICE_NAME_INVALID')
  if (input.agentVersion !== undefined) bounded(input.agentVersion, 1, 64, /^[A-Za-z0-9.+_-]+$/u,
    'ENROLLMENT_AGENT_VERSION_INVALID')
}

export class EnrollmentService {
  private readonly pool: Pool
  private readonly authority: DeviceCertificateAuthority
  private readonly now: () => Date

  constructor(pool: Pool, authority: DeviceCertificateAuthority, options: EnrollmentServiceOptions = {}) {
    this.pool = pool
    this.authority = authority
    this.now = options.now ?? (() => new Date())
  }

  async createToken(input: { expiresAt: string; actorId: string | null; deviceGroup?: string | null }):
      Promise<{ id: string; token: string; expiresAt: string }> {
    const now = this.now()
    const expiresAt = new Date(input.expiresAt)
    if (!Number.isFinite(expiresAt.getTime()) || expiresAt <= now ||
        expiresAt.getTime() - now.getTime() > MAX_TOKEN_LIFETIME_MS) throw new Error('ENROLLMENT_TOKEN_EXPIRY_INVALID')
    if (input.deviceGroup !== undefined && input.deviceGroup !== null) {
      bounded(input.deviceGroup, 1, 128, /^[A-Za-z0-9._:-]+$/u, 'ENROLLMENT_DEVICE_GROUP_INVALID')
    }
    const id = randomUUID()
    const token = randomBytes(TOKEN_BYTES).toString('base64url')
    await this.pool.query(`
      insert into enrollment_tokens(id, token_hash, device_group, expires_at, max_uses, created_by)
      values($1, $2, $3, $4, 1, $5)
    `, [id, tokenHash(token), input.deviceGroup ?? null, expiresAt.toISOString(), input.actorId])
    return { id, token, expiresAt: expiresAt.toISOString() }
  }

  async enroll(input: { token: string; csrPem: string; installId: string; deviceName: string; agentVersion: string }):
      Promise<EnrollmentResult> {
    validateMetadata(input)
    const now = this.now()
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      const consumed = await client.query<{ id: string }>(`
        update enrollment_tokens set
          use_count = use_count + 1,
          consumed_at = case when use_count + 1 >= max_uses then $2 else consumed_at end
        where token_hash = $1 and expires_at > $2 and use_count < max_uses
        returning id
      `, [tokenHash(input.token), now.toISOString()])
      if (!consumed.rows[0]) throw new Error('ENROLLMENT_TOKEN_UNAVAILABLE')
      const deviceId = `device-${randomUUID()}`
      const issued = await this.authority.issueDeviceCertificate({
        csrPem: input.csrPem,
        installId: input.installId,
        deviceId,
      })
      await client.query(`
        insert into devices(id, name, agent_version, operating_system, state, policy_generation,
          certificate_serial, last_seen_at)
        values($1, $2, $3, 'Windows', 'attention', 0, $4, $5)
      `, [deviceId, input.deviceName, input.agentVersion, issued.serialNumber, now.toISOString()])
      await this.insertCertificate(client, deviceId, issued)
      await client.query('commit')
      return { deviceId, caCertificatePem: this.authority.caCertificatePem, ...issued }
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  }

  async rotate(input: { deviceId: string; currentFingerprintSha256: string; csrPem: string; installId: string }):
      Promise<IssuedDeviceCertificate> {
    validateMetadata({ installId: input.installId })
    bounded(input.deviceId, 3, 128, /^[A-Za-z0-9._:-]+$/u, 'ENROLLMENT_DEVICE_ID_INVALID')
    bounded(input.currentFingerprintSha256, 64, 64, /^[a-f0-9]{64}$/u, 'CERTIFICATE_FINGERPRINT_INVALID')
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      const current = await client.query<{ id: string }>(`
        select id from device_certificates
        where device_id = $1 and fingerprint_sha256 = $2 and revoked_at is null and expires_at > $3
      `, [input.deviceId, input.currentFingerprintSha256, this.now().toISOString()])
      if (!current.rows[0]) throw new Error('CERTIFICATE_CURRENT_INVALID')
      const issued = await this.authority.issueDeviceCertificate({
        csrPem: input.csrPem,
        installId: input.installId,
        deviceId: input.deviceId,
      })
      const newId = await this.insertCertificate(client, input.deviceId, issued)
      await client.query('update device_certificates set replaced_by_id = $1 where id = $2', [newId, current.rows[0].id])
      await client.query('commit')
      return issued
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  }

  async activateRotation(deviceId: string, fingerprintSha256: string): Promise<void> {
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      const next = await client.query<{ id: string; serial_number: string }>(`
        select id, serial_number from device_certificates
        where device_id = $1 and fingerprint_sha256 = $2 and revoked_at is null and expires_at > $3
      `, [deviceId, fingerprintSha256, this.now().toISOString()])
      if (!next.rows[0]) throw new Error('CERTIFICATE_ROTATION_INVALID')
      await client.query(`
        update device_certificates set revoked_at = $1
        where device_id = $2 and replaced_by_id = $3 and revoked_at is null
      `, [this.now().toISOString(), deviceId, next.rows[0].id])
      await client.query('update devices set certificate_serial = $1, updated_at = $2 where id = $3',
        [next.rows[0].serial_number, this.now().toISOString(), deviceId])
      await client.query('commit')
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  }

  async revoke(fingerprintSha256: string): Promise<void> {
    const result = await this.pool.query(`
      update device_certificates set revoked_at = $1
      where fingerprint_sha256 = $2 and revoked_at is null
    `, [this.now().toISOString(), fingerprintSha256])
    if (result.rowCount !== 1) throw new Error('CERTIFICATE_NOT_ACTIVE')
  }

  async isCertificateActive(fingerprintSha256: string): Promise<boolean> {
    const result = await this.pool.query(`
      select id from device_certificates
      where fingerprint_sha256 = $1 and revoked_at is null and expires_at > $2
    `, [fingerprintSha256, this.now().toISOString()])
    return result.rowCount === 1
  }

  private async insertCertificate(client: PoolClient, deviceId: string, issued: IssuedDeviceCertificate): Promise<string> {
    const id = randomUUID()
    await client.query(`
      insert into device_certificates(id, device_id, serial_number, fingerprint_sha256, certificate_pem,
        issued_at, expires_at)
      values($1, $2, $3, $4, $5, $6, $7)
    `, [id, deviceId, issued.serialNumber, issued.fingerprintSha256, issued.certificatePem,
      issued.issuedAt, issued.expiresAt])
    return id
  }
}
