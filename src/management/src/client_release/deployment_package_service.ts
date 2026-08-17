import { randomBytes, randomUUID } from 'node:crypto'
import { createReadStream, createWriteStream } from 'node:fs'
import { lstat, open, unlink } from 'node:fs/promises'
import archiver from 'archiver'
import { AuditRepository } from '../audit.ts'
import { enrollmentTokenFingerprint } from '../enrollment/enrollment_token_key.ts'
import type { ClientReleaseStore } from './client_release_store.ts'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const SHA256 = /^[a-f0-9]{64}$/u
const DAY_MS = 24 * 60 * 60 * 1000
const DOWNLOAD_TICKET_MS = 2 * 60 * 1000

interface QueryResult<T> { rows: T[]; rowCount: number | null }
interface Queryable { query<T = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<QueryResult<T>> }
interface Database extends Queryable { connect(): Promise<Queryable & { release(): void }> }

interface ReleaseRow {
  id: string; version: string; executableName: string; executableSha256: string; executableSize: number | string
  executableObjectKey: string; sidecarName: string; sidecarSha256: string; sidecarSize: number | string
  sidecarObjectKey: string; status: string
}

export interface DeploymentSigningKey {
  usage: 'policy' | 'task' | 'uninstall'; algorithm: 'ed25519'; keyId: string; publicKeyPem: string
}

export interface DeploymentPackageOptions {
  tenantId: string
  tokenHmacKey: Buffer
  managementUrl: string
  trustAnchorSha256: string
  signingKeys: DeploymentSigningKey[]
  maxArchiveBytes: number
  now?: () => Date
}

export interface DeploymentPackage {
  readonly id: string
  readonly filename: string
  readonly contentLength: number
  readonly expiresAt: string
}
export type DeploymentStatus = 'unused' | 'used' | 'expired' | 'revoked'
export interface DeploymentRecord {
  readonly id: string
  readonly releaseId: string
  readonly version: string
  readonly createdAt: string
  readonly expiresAt: string
  readonly status: DeploymentStatus
  readonly usedAt: string | null
  readonly revokedAt: string | null
}

export interface DeploymentAuditContext { actorId: string | null; sourceIp: string | null }

export function deploymentContentDisposition(filename: string): string {
  if (!/^[A-Za-z0-9._-]{1,180}$/u.test(filename)) throw new Error('DEPLOYMENT_FILENAME_INVALID')
  return `attachment; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(filename)}`
}

interface InternalPackage { path: string; id: string; clientReleaseId: string; version: string;
  tokenFingerprint: string; opened: boolean }
interface DownloadTicket { deployment: DeploymentPackage; actorId: string; sessionId: string; expiresAt: number }

const SELECT_RELEASE = `select id, version, executable_name as "executableName",
  executable_sha256 as "executableSha256", executable_size as "executableSize",
  executable_object_key as "executableObjectKey", sidecar_name as "sidecarName",
  sidecar_sha256 as "sidecarSha256", sidecar_size as "sidecarSize",
  sidecar_object_key as "sidecarObjectKey", status from client_releases
  where tenant_id = $1 and id = $2`

function validateOptions(options: DeploymentPackageOptions): void {
  let url: URL
  try { url = new URL(options.managementUrl) } catch { throw new Error('DEPLOYMENT_OPTIONS_INVALID') }
  if (!options.tenantId || !Buffer.isBuffer(options.tokenHmacKey) || options.tokenHmacKey.length !== 32 ||
      url.protocol !== 'https:' || url.origin !== options.managementUrl || !SHA256.test(options.trustAnchorSha256) ||
      !Number.isSafeInteger(options.maxArchiveBytes) || options.maxArchiveBytes < 1 || options.signingKeys.length < 1) {
    throw new Error('DEPLOYMENT_OPTIONS_INVALID')
  }
}

async function pipelineArchive(outputPath: string, entries: readonly { path?: string; data?: Buffer; name: string }[],
    maxBytes: number): Promise<number> {
  const archive = archiver('zip', { store: true, forceZip64: false })
  let failure: unknown
  archive.on('warning', (error) => { failure ??= error })
  archive.on('error', (error) => { failure ??= error })
  try {
    const sink = createWriteStream(outputPath, { flags: 'wx', mode: 0o600 })
    const completed = new Promise<void>((resolve, reject) => {
      sink.once('close', resolve); sink.once('error', reject)
      archive.once('error', reject)
    })
    archive.pipe(sink)
    for (const entry of entries) {
      if (entry.path) archive.file(entry.path, { name: entry.name })
      else archive.append(entry.data!, { name: entry.name })
    }
    await archive.finalize(); await completed
    if (failure) throw failure
    const output = await open(outputPath, 'r+')
    let metadata
    try { await output.sync(); metadata = await output.stat() } finally { await output.close() }
    if (!metadata.isFile() || metadata.size < 1 || metadata.size > maxBytes) throw new Error('DEPLOYMENT_PACKAGE_TOO_LARGE')
    return metadata.size
  } finally {
    archive.destroy()
  }
}

export class DeploymentPackageService {
  private readonly packages = new WeakMap<DeploymentPackage, InternalPackage>()
  private readonly downloadTickets = new Map<string, DownloadTicket>()
  private readonly pendingDeploymentIds = new Set<string>()
  private readonly database: Database
  private readonly store: ClientReleaseStore
  private readonly options: DeploymentPackageOptions
  private readonly now: () => Date
  private archiveFailureForTest?: Error
  private activationFailureForTest?: Error
  private auditFailureForTest?: Error
  private downloadAuditFailureForTest?: Error
  private cleanupTimer: NodeJS.Timeout | undefined
  private cleanupRunning = false

  constructor(database: Database, store: ClientReleaseStore, options: DeploymentPackageOptions) {
    validateOptions(options)
    this.database = database; this.store = store; this.options = options
    this.now = options.now ?? (() => new Date())
  }

  setArchiveFailureForTest(error: Error): void { this.archiveFailureForTest = error }
  setActivationFailureForTest(error: Error): void { this.activationFailureForTest = error }
  setAuditFailureForTest(error: Error): void { this.auditFailureForTest = error }
  setDownloadAuditFailureForTest(error: Error): void { this.downloadAuditFailureForTest = error }

  async createDeployment(releaseId: string, audit: DeploymentAuditContext): Promise<DeploymentPackage> {
    if (!UUID.test(releaseId)) throw new Error('RELEASE_ID_INVALID')
    await this.store.assertCapacity(this.options.maxArchiveBytes + 1024 * 1024 * 1024)
    const initial = await this.database.query<ReleaseRow>(SELECT_RELEASE, [this.options.tenantId, releaseId])
    const release = initial.rows[0]
    if (!release || release.status !== 'published') throw new Error('RELEASE_STATE_INVALID')
    const token = randomBytes(32).toString('base64url')
    const tokenId = randomUUID(); const tempName = this.store.createTempName()
    const packagePath = this.store.tempPath(tempName)
    const expiresAt = new Date(this.now().getTime() + DAY_MS).toISOString()
    const enrollment = Buffer.from(JSON.stringify({
      version: 1, managementUrl: this.options.managementUrl, tenantId: this.options.tenantId,
      trustAnchorSha256: this.options.trustAnchorSha256, enrollmentToken: token,
      signingKeys: this.options.signingKeys,
    }))
    if (enrollment.length > 64 * 1024) throw new Error('DEPLOYMENT_ENROLLMENT_TOO_LARGE')
    let success = false; let result: DeploymentPackage | undefined
    try {
      let contentLength = 0
      await this.store.withStoredObject(release.executableObjectKey, release.executableSha256,
        Number(release.executableSize), async (executablePath) => this.store.withStoredObject(
          release.sidecarObjectKey, release.sidecarSha256, Number(release.sidecarSize), async (sidecarPath) => {
            if (this.archiveFailureForTest) throw this.archiveFailureForTest
            contentLength = await pipelineArchive(packagePath, [
              { path: executablePath, name: release.executableName },
              { path: sidecarPath, name: release.sidecarName },
              { data: enrollment, name: 'PersonalSafer-enrollment.json' },
            ], this.options.maxArchiveBytes)
          }))
      const shortId = tokenId.slice(0, 8)
      const tokenFingerprint = enrollmentTokenFingerprint(this.options.tokenHmacKey, token)
      result = Object.freeze({ id: tokenId,
        filename: `PersonalSafer-${release.version}-deployment-${shortId}.zip`, contentLength, expiresAt })
      this.packages.set(result, { path: packagePath, id: tokenId, clientReleaseId: release.id,
        version: release.version, tokenFingerprint, opened: false })
      await this.insertPendingToken(release, tokenId, tokenFingerprint, expiresAt, audit.actorId)
      await this.auditPendingDeployment(release, tokenId, tokenFingerprint, expiresAt, audit)
      this.pendingDeploymentIds.add(tokenId)
      success = true
      return result
    } finally {
      enrollment.fill(0)
      if (!success) {
        if (result) this.packages.delete(result)
        await unlink(packagePath).catch(() => undefined)
      }
    }
  }

  async listDeployments(): Promise<DeploymentRecord[]> {
    const result = await this.database.query<{ id: string; releaseId: string; version: string;
      createdAt: Date | string; expiresAt: Date | string; useCount: number; consumedAt: Date | string | null;
      revokedAt: Date | string | null }>(`select t.id, t.client_release_id as "releaseId", r.version,
        t.created_at as "createdAt", t.expires_at as "expiresAt", t.use_count as "useCount",
        t.consumed_at as "consumedAt", t.revoked_at as "revokedAt"
        from enrollment_tokens t join client_releases r on r.id = t.client_release_id
        where r.tenant_id = $1 order by t.created_at desc limit 100`, [this.options.tenantId])
    const now = this.now().getTime()
    return result.rows.map((row) => {
      const usedAt = row.consumedAt ? new Date(row.consumedAt).toISOString() : null
      const revokedAt = row.revokedAt ? new Date(row.revokedAt).toISOString() : null
      const expiresAt = new Date(row.expiresAt).toISOString()
      const status: DeploymentStatus = revokedAt && !this.pendingDeploymentIds.has(row.id) ? 'revoked'
        : (usedAt || Number(row.useCount) > 0) ? 'used'
          : new Date(expiresAt).getTime() <= now ? 'expired' : 'unused'
      return Object.freeze({ id: row.id, releaseId: row.releaseId, version: row.version,
        createdAt: new Date(row.createdAt).toISOString(), expiresAt, status, usedAt, revokedAt })
    })
  }

  createDownloadTicket(deployment: DeploymentPackage, owner: { actorId: string; sessionId: string },
      ttlMs = DOWNLOAD_TICKET_MS): { ticket: string; deploymentId: string; downloadUrl: string } {
    if (!this.packages.has(deployment) || !owner.actorId || !owner.sessionId || !Number.isFinite(ttlMs)) {
      throw new Error('DEPLOYMENT_DOWNLOAD_TICKET_INVALID')
    }
    const ticket = randomBytes(32).toString('base64url')
    this.downloadTickets.set(ticket, { deployment, actorId: owner.actorId, sessionId: owner.sessionId,
      expiresAt: this.now().getTime() + ttlMs })
    return { ticket, deploymentId: deployment.id, downloadUrl: `/api/v1/deployment-downloads/${ticket}` }
  }

  consumeDownloadTicket(ticket: string, owner: { actorId: string; sessionId: string }):
      { deployment: DeploymentPackage } {
    if (!/^[A-Za-z0-9_-]{43}$/u.test(ticket)) throw new Error('DEPLOYMENT_DOWNLOAD_TICKET_INVALID')
    const entry = this.downloadTickets.get(ticket)
    if (!entry || entry.expiresAt <= this.now().getTime() || entry.actorId !== owner.actorId ||
        entry.sessionId !== owner.sessionId) throw new Error('DEPLOYMENT_DOWNLOAD_TICKET_INVALID')
    this.downloadTickets.delete(ticket)
    return { deployment: entry.deployment }
  }

  async activateDownload(deployment: DeploymentPackage, audit: DeploymentAuditContext): Promise<void> {
    if (!this.pendingDeploymentIds.has(deployment.id)) throw new Error('DEPLOYMENT_DOWNLOAD_TICKET_INVALID')
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const activated = await client.query<{ clientReleaseId: string; tokenHash: string }>(`update enrollment_tokens
        set revoked_at = null where id = $1 and revoked_at is not null and consumed_at is null and use_count = 0
        returning client_release_id as "clientReleaseId", token_hash as "tokenHash"`, [deployment.id])
      const row = activated.rows[0]
      if (!row || !SHA256.test(row.tokenHash)) throw new Error('DEPLOYMENT_DOWNLOAD_TICKET_INVALID')
      await new AuditRepository(client).append({ actorId: audit.actorId, action: 'deployment_package.activate',
        targetType: 'enrollment_token', targetId: deployment.id, outcome: 'success', ipAddress: audit.sourceIp,
        details: { clientReleaseId: row.clientReleaseId, tokenFingerprint: row.tokenHash,
          expiresAt: deployment.expiresAt } })
      await client.query('commit'); this.pendingDeploymentIds.delete(deployment.id)
    } catch (error) { await client.query('rollback').catch(() => undefined); throw error } finally { client.release() }
  }

  async cleanupExpiredDownloadTickets(): Promise<void> {
    const now = this.now().getTime(); const expired: Array<[string, DownloadTicket]> = []
    for (const [ticket, entry] of this.downloadTickets) {
      if (entry.expiresAt <= now) expired.push([ticket, entry])
    }
    for (const [ticket, entry] of expired) {
      try {
        await this.expirePendingDeployment(entry.deployment, entry.actorId)
        this.downloadTickets.delete(ticket); this.pendingDeploymentIds.delete(entry.deployment.id)
      } finally { await this.cleanup(entry.deployment) }
    }
  }

  start(intervalMs = 60_000): void {
    if (this.cleanupTimer || !Number.isSafeInteger(intervalMs) || intervalMs < 1 || intervalMs > DOWNLOAD_TICKET_MS) return
    this.cleanupTimer = setInterval(() => {
      if (this.cleanupRunning) return
      this.cleanupRunning = true
      void this.cleanupExpiredDownloadTickets().finally(() => { this.cleanupRunning = false })
    }, intervalMs)
    this.cleanupTimer.unref()
  }

  stop(): void {
    if (this.cleanupTimer) clearInterval(this.cleanupTimer)
    this.cleanupTimer = undefined
  }

  openStream(deployment: DeploymentPackage): NodeJS.ReadableStream {
    const internal = this.packages.get(deployment)
    if (!internal || internal.id !== deployment.id || internal.opened) throw new Error('DEPLOYMENT_PACKAGE_INVALID')
    internal.opened = true
    return createReadStream(internal.path)
  }

  async cleanup(deployment: DeploymentPackage): Promise<void> {
    const internal = this.packages.get(deployment)
    this.packages.delete(deployment)
    if (internal) await unlink(internal.path).catch(() => undefined)
    for (const [ticket, entry] of this.downloadTickets) {
      if (entry.deployment === deployment) this.downloadTickets.delete(ticket)
    }
  }

  async revokeToken(tokenId: string, audit: DeploymentAuditContext): Promise<void> {
    if (!UUID.test(tokenId)) throw new Error('ENROLLMENT_TOKEN_ID_INVALID')
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const pending = this.pendingDeploymentIds.has(tokenId)
      const result = await client.query<{ clientReleaseId: string; expiresAt: Date | string }>(`update enrollment_tokens
        set revoked_at = $1 where id = $2 and (revoked_at is null or $4 = true) and consumed_at is null and use_count = 0
          and expires_at > $1 and client_release_id in (select id from client_releases where tenant_id = $3)
        returning client_release_id as "clientReleaseId", expires_at as "expiresAt"`,
      [this.now().toISOString(), tokenId, this.options.tenantId, pending])
      const row = result.rows[0]
      if (!row) throw new Error('ENROLLMENT_TOKEN_UNAVAILABLE')
      const fingerprint = await client.query<{ tokenHash: string }>(
        'select token_hash as "tokenHash" from enrollment_tokens where id = $1', [tokenId])
      const tokenFingerprint = fingerprint.rows[0]?.tokenHash
      if (!tokenFingerprint || !SHA256.test(tokenFingerprint)) throw new Error('ENROLLMENT_TOKEN_UNAVAILABLE')
      await new AuditRepository(client).append({ actorId: audit.actorId, action: 'deployment_package.revoke',
        targetType: 'enrollment_token', targetId: tokenId, outcome: 'success', ipAddress: audit.sourceIp,
        details: { clientReleaseId: row.clientReleaseId, tokenFingerprint,
          expiresAt: new Date(row.expiresAt).toISOString() } })
      await client.query('commit')
      this.pendingDeploymentIds.delete(tokenId)
    } catch (error) { await client.query('rollback').catch(() => undefined); throw error } finally { client.release() }
  }

  async finishDownload(deployment: DeploymentPackage, outcome: 'success' | 'interrupted',
      audit: DeploymentAuditContext): Promise<void> {
    const internal = this.packages.get(deployment)
    if (!internal || internal.id !== deployment.id) throw new Error('DEPLOYMENT_PACKAGE_INVALID')
    const input = { actorId: audit.actorId, action: 'deployment_package.download',
      targetType: 'enrollment_token', targetId: deployment.id, outcome: outcome === 'success' ? 'success' : 'failed',
      ipAddress: audit.sourceIp, details: { clientReleaseId: internal.clientReleaseId, version: internal.version,
        tokenFingerprint: internal.tokenFingerprint, expiresAt: deployment.expiresAt, result: outcome } } as const
    try {
      let lastError: unknown
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          if (this.downloadAuditFailureForTest) throw this.downloadAuditFailureForTest
          await new AuditRepository(this.database).append(input); return
        } catch (error) { lastError = error }
      }
      await this.database.query(`insert into deployment_audit_outbox(id, actor_id, action, target_type, target_id,
        outcome, details, ip_address, attempt_count, next_attempt_at) values($1,$2,$3,$4,$5,$6,$7::jsonb,$8,3,$9)`,
      [randomUUID(), input.actorId, input.action, input.targetType, input.targetId, input.outcome,
        JSON.stringify(input.details), input.ipAddress, this.now().toISOString()])
      void lastError
    } finally { await this.cleanup(deployment) }
  }

  private async insertPendingToken(release: ReleaseRow, tokenId: string, tokenFingerprint: string, expiresAt: string,
      actorId: string | null): Promise<void> {
    await this.database.query(`insert into enrollment_tokens(id, token_hash, expires_at, max_uses, created_by,
      client_release_id, revoked_at) values($1,$2,$3,1,$4,$5,$6)`,
    [tokenId, tokenFingerprint, expiresAt, actorId, release.id,
      this.now().toISOString()])
  }

  private async auditPendingDeployment(release: ReleaseRow, tokenId: string, tokenFingerprint: string, expiresAt: string,
      audit: DeploymentAuditContext): Promise<void> {
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const locked = await client.query<{ status: string }>(`${SELECT_RELEASE} for update`,
        [this.options.tenantId, release.id])
      if (locked.rows[0]?.status !== 'published') throw new Error('RELEASE_STATE_INVALID')
      if (this.auditFailureForTest) throw this.auditFailureForTest
      await new AuditRepository(client).append({ actorId: audit.actorId, action: 'deployment_package.create',
        targetType: 'enrollment_token', targetId: tokenId, outcome: 'success', ipAddress: audit.sourceIp,
        details: { clientReleaseId: release.id, version: release.version, tokenFingerprint, expiresAt } })
      if (this.activationFailureForTest) throw this.activationFailureForTest
      await client.query('commit')
    } catch (error) {
      await client.query('rollback').catch(() => undefined)
      throw error
    } finally { client.release() }
  }

  private async expirePendingDeployment(deployment: DeploymentPackage, actorId: string): Promise<void> {
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const result = await client.query<{ clientReleaseId: string; tokenHash: string }>(`select client_release_id as
        "clientReleaseId", token_hash as "tokenHash" from enrollment_tokens where id = $1 and revoked_at is not null
        and consumed_at is null and use_count = 0 for update`, [deployment.id])
      const row = result.rows[0]
      if (!row || !SHA256.test(row.tokenHash)) throw new Error('ENROLLMENT_TOKEN_UNAVAILABLE')
      await new AuditRepository(client).append({ actorId, action: 'deployment_package.expire',
        targetType: 'enrollment_token', targetId: deployment.id, outcome: 'success', ipAddress: null,
        details: { clientReleaseId: row.clientReleaseId, tokenFingerprint: row.tokenHash,
          expiresAt: deployment.expiresAt, reason: 'ticket_expired' } })
      await client.query('commit')
    } catch (error) { await client.query('rollback').catch(() => undefined); throw error } finally { client.release() }
  }

}
