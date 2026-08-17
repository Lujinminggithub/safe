import { randomUUID } from 'node:crypto'
import { AuditRepository, type AuditInput } from '../audit.ts'
import type { AuthenticodeVerifier } from './authenticode_verifier.ts'
import type { ClientReleaseStore, PreparedReleaseObject } from './client_release_store.ts'
import type { ClientReleaseDto, ClientReleaseStatus, CreateClientReleaseInput, UpgradeSidecar } from './client_release_types.ts'
import type { SidecarVerifier } from './sidecar_verifier.ts'

const VERSION = /^\d+\.\d+\.\d+(?:[.-]\d+)?$/u
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const RESERVED = /^(?:con|prn|aux|nul|com(?:[1-9]|[¹²³])|lpt(?:[1-9]|[¹²³]))(?:\.|$)/iu

interface QueryResult<T> { rows: T[]; rowCount: number | null }
interface Queryable { query<T = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<QueryResult<T>> }
interface Database extends Queryable { connect(): Promise<Queryable & { release(): void }> }

interface ReleaseRow {
  id: string; tenantId: string; version: string; executableName: string; executableSha256: string
  executableSize: number | string; sidecarName: string; sidecarSha256: string; sidecarSize: number | string
  signerFingerprintSha256: string; sidecarMetadata: UpgradeSidecar; status: ClientReleaseStatus
  createdAt: Date | string; publishedAt: Date | string | null; disabledAt: Date | string | null
}

export interface ClientReleaseServiceOptions {
  tenantId: string
  maxExecutableBytes: number
  maxSidecarBytes: number
  now?: () => Date
}

export type ClientReleaseAuditContext = Omit<AuditInput, 'targetId' | 'details'>

function auditDetails(release: ClientReleaseDto): Record<string, unknown> {
  return { version: release.version, executableSize: release.executableSize, sidecarSize: release.sidecarSize,
    executableSha256: release.executableSha256, sidecarSha256: release.sidecarSha256, result: release.status }
}

async function appendAudit(client: Queryable, audit: ClientReleaseAuditContext | undefined,
    release: ClientReleaseDto): Promise<void> {
  if (!audit) return
  await new AuditRepository(client).append({ ...audit, targetId: release.id, details: auditDetails(release) })
}

function dto(row: ReleaseRow): ClientReleaseDto {
  return { id: row.id, tenantId: row.tenantId, version: row.version, executableName: row.executableName,
    executableSha256: row.executableSha256, executableSize: Number(row.executableSize), sidecarName: row.sidecarName,
    sidecarSha256: row.sidecarSha256, sidecarSize: Number(row.sidecarSize),
    signerFingerprintSha256: row.signerFingerprintSha256, sidecarMetadata: structuredClone(row.sidecarMetadata),
    status: row.status, createdAt: new Date(row.createdAt).toISOString(),
    publishedAt: row.publishedAt === null ? null : new Date(row.publishedAt).toISOString(),
    disabledAt: row.disabledAt === null ? null : new Date(row.disabledAt).toISOString() }
}

function safeName(name: string, extension: '.exe' | '.psup'): string {
  if (name.length < extension.length + 1 || name.length > 255 || /[\u0000-\u001f\u007f<>:"/\\|?*]/u.test(name) ||
      name.endsWith('.') || name.endsWith(' ') || RESERVED.test(name) || !name.toLowerCase().endsWith(extension)) {
    throw new Error('RELEASE_FILENAME_INVALID')
  }
  return name.slice(0, -extension.length)
}

const SELECT = `select id, tenant_id as "tenantId", version, executable_name as "executableName",
  executable_sha256 as "executableSha256", executable_size as "executableSize", sidecar_name as "sidecarName",
  sidecar_sha256 as "sidecarSha256", sidecar_size as "sidecarSize",
  signer_fingerprint_sha256 as "signerFingerprintSha256", sidecar_metadata as "sidecarMetadata", status,
  created_at as "createdAt", published_at as "publishedAt", disabled_at as "disabledAt" from client_releases`

export class ClientReleaseService {
  private readonly database: Database
  private readonly store: ClientReleaseStore
  private readonly sidecars: SidecarVerifier
  private readonly authenticode: AuthenticodeVerifier
  private readonly options: ClientReleaseServiceOptions
  constructor(database: Database, store: ClientReleaseStore, sidecars: SidecarVerifier,
      authenticode: AuthenticodeVerifier, options: ClientReleaseServiceOptions) {
    if (!options.tenantId || !Number.isSafeInteger(options.maxExecutableBytes) || options.maxExecutableBytes < 1 ||
        !Number.isSafeInteger(options.maxSidecarBytes) || options.maxSidecarBytes < 1) throw new Error('RELEASE_OPTIONS_INVALID')
    this.database = database; this.store = store; this.sidecars = sidecars
    this.authenticode = authenticode; this.options = options
  }

  async createDraft(input: CreateClientReleaseInput, audit?: ClientReleaseAuditContext): Promise<ClientReleaseDto> {
    if (!VERSION.test(input.version)) throw new Error('RELEASE_VERSION_INVALID')
    const executableBase = safeName(input.executableName, '.exe')
    const sidecarBase = safeName(input.sidecarName, '.psup')
    if (executableBase !== sidecarBase) throw new Error('RELEASE_BASENAME_MISMATCH')
    let executable: PreparedReleaseObject | undefined; let sidecarFile: PreparedReleaseObject | undefined
    try {
      executable = await this.store.prepare(input.executableTempName, this.options.maxExecutableBytes)
      sidecarFile = await this.store.prepare(input.sidecarTempName, this.options.maxSidecarBytes)
      const serialized = await this.store.readPreparedText(sidecarFile)
      const metadata = this.sidecars.verify(serialized, executable.sha256, input.version)
      const signerFingerprint = await this.store.withPreparedPath(executable,
        (ownedPath) => this.authenticode.verify(ownedPath))
      const executableObject = await this.store.publishPrepared(executable)
      const sidecarObject = await this.store.publishPrepared(sidecarFile)
      return await this.insertDraft(input, executable, sidecarFile, executableObject.objectKey,
        sidecarObject.objectKey, metadata, signerFingerprint, audit)
    } finally {
      if (executable) await this.store.discardPrepared(executable)
      if (sidecarFile) await this.store.discardPrepared(sidecarFile)
    }
  }

  private async insertDraft(input: CreateClientReleaseInput, executable: PreparedReleaseObject,
      sidecarFile: PreparedReleaseObject, executableObjectKey: string, sidecarObjectKey: string,
      metadata: UpgradeSidecar, signerFingerprint: string,
      audit?: ClientReleaseAuditContext): Promise<ClientReleaseDto> {
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const id = randomUUID()
      const result = await client.query<ReleaseRow>(`insert into client_releases(
        id, tenant_id, version, executable_name, executable_sha256, executable_size, executable_object_key,
        sidecar_name, sidecar_sha256, sidecar_size, sidecar_object_key, signer_fingerprint_sha256,
        sidecar_metadata, status, created_by
      ) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,'draft',$14)
      returning id, tenant_id as "tenantId", version, executable_name as "executableName",
        executable_sha256 as "executableSha256", executable_size as "executableSize", sidecar_name as "sidecarName",
        sidecar_sha256 as "sidecarSha256", sidecar_size as "sidecarSize",
        signer_fingerprint_sha256 as "signerFingerprintSha256", sidecar_metadata as "sidecarMetadata", status,
        created_at as "createdAt", published_at as "publishedAt", disabled_at as "disabledAt"`,
      [id, this.options.tenantId, input.version, input.executableName, executable.sha256, executable.size,
        executableObjectKey, input.sidecarName, sidecarFile.sha256, sidecarFile.size, sidecarObjectKey,
        signerFingerprint, JSON.stringify(metadata), input.actorId])
      const row = result.rows[0]
      if (!row) throw new Error('RELEASE_INSERT_FAILED')
      const release = dto(row)
      await appendAudit(client, audit, release)
      await client.query('commit')
      return release
    } catch (error) {
      try { await client.query('rollback') } catch { /* preserve the original database failure */ }
      if ((error as { code?: string }).code === '23505' || (error instanceof Error && /duplicate key/iu.test(error.message))) {
        throw new Error('RELEASE_DUPLICATE')
      }
      throw error
    } finally { client.release() }
  }

  replaceFiles(_id: string, _input: CreateClientReleaseInput): Promise<never> {
    return Promise.reject(new Error('RELEASE_IMMUTABLE'))
  }

  async publish(id: string, audit?: ClientReleaseAuditContext): Promise<ClientReleaseDto> {
    return this.transition(id, 'draft', 'published', audit)
  }
  async disable(id: string, audit?: ClientReleaseAuditContext): Promise<ClientReleaseDto> {
    return this.transition(id, 'published', 'disabled', audit)
  }

  async get(id: string): Promise<ClientReleaseDto | null> {
    if (!UUID.test(id)) throw new Error('RELEASE_ID_INVALID')
    const result = await this.database.query<ReleaseRow>(`${SELECT} where tenant_id = $1 and id = $2`,
      [this.options.tenantId, id])
    return result.rows[0] ? dto(result.rows[0]) : null
  }

  async list(): Promise<ClientReleaseDto[]> {
    const result = await this.database.query<ReleaseRow>(`${SELECT} where tenant_id = $1 order by created_at desc`,
      [this.options.tenantId])
    return result.rows.map(dto)
  }

  private async transition(id: string, from: ClientReleaseStatus, to: ClientReleaseStatus,
      audit?: ClientReleaseAuditContext): Promise<ClientReleaseDto> {
    if (!UUID.test(id)) throw new Error('RELEASE_ID_INVALID')
    const timestamp = this.options.now?.().toISOString() ?? new Date().toISOString()
    const column = to === 'published' ? 'published_at' : 'disabled_at'
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const result = await client.query<ReleaseRow>(`update client_releases set status = $4, ${column} = $5
      where id = $1 and tenant_id = $2 and status = $3 returning id, tenant_id as "tenantId", version,
      executable_name as "executableName", executable_sha256 as "executableSha256", executable_size as "executableSize",
      sidecar_name as "sidecarName", sidecar_sha256 as "sidecarSha256", sidecar_size as "sidecarSize",
      signer_fingerprint_sha256 as "signerFingerprintSha256", sidecar_metadata as "sidecarMetadata", status,
      created_at as "createdAt", published_at as "publishedAt", disabled_at as "disabledAt"`,
      [id, this.options.tenantId, from, to, timestamp])
      if (!result.rows[0]) throw new Error('RELEASE_STATE_INVALID')
      const release = dto(result.rows[0])
      await appendAudit(client, audit, release)
      await client.query('commit')
      return release
    } catch (error) {
      try { await client.query('rollback') } catch { /* preserve original failure */ }
      throw error
    } finally { client.release() }
  }
}
