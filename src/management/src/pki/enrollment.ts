import { randomBytes, randomUUID } from 'node:crypto'
import type { Pool, PoolClient } from 'pg'
import { AuditRepository } from '../audit.ts'
import { enrollmentTokenFingerprint } from '../enrollment/enrollment_token_key.ts'
import type { DeviceCertificateAuthority, IssuedDeviceCertificate } from './certificate_authority.ts'

const TOKEN_BYTES = 32
const MAX_TOKEN_LIFETIME_MS = 24 * 60 * 60 * 1000

export interface EnrollmentServiceOptions {
  now?: () => Date
  tenantId?: string
}

export interface EnrollmentResult extends IssuedDeviceCertificate {
  deviceId: string
  caCertificatePem: string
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

function canonicalDeviceId(value: string): void {
  bounded(value, 43, 43, /^[A-Za-z0-9_-]{43}$/u, 'ENROLLMENT_DEVICE_ID_INVALID')
  const decoded = Buffer.from(value, 'base64url')
  if (decoded.length !== 32 || decoded.toString('base64url') !== value) throw new Error('ENROLLMENT_DEVICE_ID_INVALID')
}

export interface DirectEnrollmentInput {
  deviceId: string
  csrPem: string
  installationId: string
  deviceName: string
  agentVersion: string
  publicKeySha256: string
  sourceIp?: string | null
}

export class EnrollmentService {
  private readonly pool: Pool
  private readonly authority: DeviceCertificateAuthority
  private readonly tokenHmacKey: Buffer
  private readonly now: () => Date
  private readonly tenantId: string

  constructor(pool: Pool, authority: DeviceCertificateAuthority, tokenHmacKey: Buffer,
      options: EnrollmentServiceOptions = {}) {
    if (!Buffer.isBuffer(tokenHmacKey) || tokenHmacKey.length !== 32) {
      throw new Error('ENROLLMENT_TOKEN_HMAC_KEY_INVALID')
    }
    this.pool = pool
    this.authority = authority
    this.tokenHmacKey = Buffer.from(tokenHmacKey)
    this.now = options.now ?? (() => new Date())
    this.tenantId = options.tenantId ?? 'tenant-local'
    bounded(this.tenantId, 1, 128, /^[A-Za-z0-9._:-]+$/u, 'ENROLLMENT_TENANT_ID_INVALID')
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
    `, [id, enrollmentTokenFingerprint(this.tokenHmacKey, token), input.deviceGroup ?? null,
      expiresAt.toISOString(), input.actorId])
    return { id, token, expiresAt: expiresAt.toISOString() }
  }

  async enroll(input: { token: string; csrPem: string; installId: string; deviceName: string; agentVersion: string }):
      Promise<EnrollmentResult> {
    validateMetadata(input)
    const now = this.now()
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      const candidate = await client.query<{ id: string; expiresAt: Date | string; revokedAt: Date | string | null;
        useCount: number; maxUses: number; clientReleaseId: string | null;
        releaseVersion: string | null; releaseTenantId: string | null }>(`
        select t.id, t.client_release_id as "clientReleaseId", r.version as "releaseVersion",
          r.tenant_id as "releaseTenantId", t.expires_at as "expiresAt", t.revoked_at as "revokedAt",
          t.use_count as "useCount", t.max_uses as "maxUses" from enrollment_tokens t
        left join client_releases r on r.id = t.client_release_id
        where t.token_hash = $1
        for update
      `, [enrollmentTokenFingerprint(this.tokenHmacKey, input.token)])
      const selected = candidate.rows[0]
      if (!selected) throw new Error('ENROLLMENT_TOKEN_UNAVAILABLE')
      if (selected.revokedAt !== null) throw new Error('ENROLLMENT_TOKEN_REVOKED')
      if (new Date(selected.expiresAt).getTime() <= now.getTime()) throw new Error('ENROLLMENT_TOKEN_EXPIRED')
      if (selected.useCount >= selected.maxUses) throw new Error('ENROLLMENT_TOKEN_USED')
      if (selected.clientReleaseId !== null &&
          (selected.releaseVersion !== input.agentVersion || selected.releaseTenantId !== this.tenantId)) {
        throw new Error('ENROLLMENT_RELEASE_VERSION_MISMATCH')
      }
      const consumed = await client.query<{ id: string }>(`
        update enrollment_tokens set
          use_count = use_count + 1,
          consumed_at = case when use_count + 1 >= max_uses then $2 else consumed_at end
        where id = $1 and use_count < max_uses returning id
      `, [selected.id, now.toISOString()])
      if (!consumed.rows[0]) throw new Error('ENROLLMENT_TOKEN_USED')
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

  async enrollDirect(input: DirectEnrollmentInput): Promise<EnrollmentResult> {
    canonicalDeviceId(input.deviceId)
    bounded(input.installationId, 36, 36,
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,
      'ENROLLMENT_INSTALL_ID_INVALID')
    validateMetadata({ installId: input.installationId, deviceName: input.deviceName,
      agentVersion: input.agentVersion })
    bounded(input.publicKeySha256, 64, 64, /^[a-f0-9]{64}$/u, 'ENROLLMENT_PUBLIC_KEY_INVALID')
    bounded(input.csrPem, 64, 64 * 1024, /^[\s\S]+$/u, 'CSR_INVALID')
    const now = this.now().toISOString()
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      await client.query(`insert into devices(id, name, agent_version, operating_system, state,
        policy_generation, last_seen_at) values($1,$2,$3,'Windows','attention',0,$4)
        on conflict(id) do update set name = excluded.name, agent_version = excluded.agent_version,
        last_seen_at = excluded.last_seen_at, updated_at = excluded.last_seen_at`,
      [input.deviceId, input.deviceName, input.agentVersion, now])
      await client.query('select id from devices where id = $1 for update', [input.deviceId])
      const existing = await client.query<{
        tenantId: string; publicKeySha256: string; certificatePem: string; serialNumber: string
        fingerprintSha256: string; issuedAt: Date | string; expiresAt: Date | string
      }>(`select i.tenant_id as "tenantId", i.public_key_sha256 as "publicKeySha256",
        c.certificate_pem as "certificatePem", c.serial_number as "serialNumber",
        c.fingerprint_sha256 as "fingerprintSha256", c.issued_at as "issuedAt", c.expires_at as "expiresAt"
        from device_installations i join device_certificates c on c.id = i.certificate_id
        where i.device_id = $1 and i.installation_id = $2 for update`, [input.deviceId, input.installationId])
      const prior = existing.rows[0]
      if (prior) {
        if (prior.tenantId !== this.tenantId || prior.publicKeySha256 !== input.publicKeySha256) {
          throw new Error('ENROLLMENT_INSTALLATION_KEY_CONFLICT')
        }
        await client.query('commit')
        return {
          deviceId: input.deviceId,
          caCertificatePem: this.authority.caCertificatePem,
          certificatePem: prior.certificatePem,
          serialNumber: prior.serialNumber,
          fingerprintSha256: prior.fingerprintSha256,
          issuedAt: new Date(prior.issuedAt).toISOString(),
          expiresAt: new Date(prior.expiresAt).toISOString(),
        }
      }
      const issued = await this.authority.issueDeviceCertificate({
        csrPem: input.csrPem,
        installId: input.installationId,
        deviceId: input.deviceId,
      })
      const certificateId = await this.insertCertificate(client, input.deviceId, issued)
      await client.query(`insert into device_installations(
        id, tenant_id, device_id, installation_id, public_key_sha256, certificate_id, created_at
      ) values($1,$2,$3,$4,$5,$6,$7)`, [randomUUID(), this.tenantId, input.deviceId, input.installationId,
        input.publicKeySha256, certificateId, now])
      await client.query('update devices set certificate_serial = $1, updated_at = $2 where id = $3',
        [issued.serialNumber, now, input.deviceId])
      await new AuditRepository(client).append({
        actorId: null, action: 'agent.enroll_direct', targetType: 'device', targetId: input.deviceId,
        outcome: 'success', ipAddress: input.sourceIp ?? null,
        details: { tenantId: this.tenantId, installationId: input.installationId,
          publicKeySha256: input.publicKeySha256, agentVersion: input.agentVersion },
      })
      await client.query('commit')
      return { deviceId: input.deviceId, caCertificatePem: this.authority.caCertificatePem, ...issued }
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally { client.release() }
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
