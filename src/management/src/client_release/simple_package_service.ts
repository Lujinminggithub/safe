import { randomUUID } from 'node:crypto'
import { createReadStream, createWriteStream, type ReadStream } from 'node:fs'
import { open } from 'node:fs/promises'
import archiver from 'archiver'

import { AuditRepository } from '../audit.ts'
import type { ClientReleaseStore, PreparedReleaseObject, StoredReleaseObject } from './client_release_store.ts'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const SHA256 = /^[a-f0-9]{64}$/u
const INSTALLER_NAME = /^PersonalSafer Setup (\d+\.\d+\.\d+(?:\.\d+)?)\.exe$/u
const REQUIRED_KEY_USAGES: ReadonlySet<PackageSigningKey['usage']> = new Set(['policy', 'task', 'uninstall'])

interface QueryResult<T> { rows: T[]; rowCount: number | null }
interface Queryable { query<T = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<QueryResult<T>> }
interface Database extends Queryable { connect(): Promise<Queryable & { release(): void }> }

export interface PackageSigningKey {
  usage: 'policy' | 'task' | 'uninstall'
  algorithm: 'ed25519'
  keyId: string
  publicKeyPem: string
}

export interface SimplePackageServiceOptions {
  tenantId: string
  managementUrl: string
  trustAnchorSha256: string
  signingKeys: PackageSigningKey[]
  maxExecutableBytes: number
  maxArchiveBytes: number
  now?: () => Date
}

export interface PackageReleaseDto {
  id: string
  version: string
  executableName: string
  executableSha256: string
  executableSize: number
  zipName: string
  zipSha256: string
  zipSize: number
  createdBy: string
  createdAt: string
  current: boolean
}

export interface PackageAuditContext { actorId: string; sourceIp: string | null }

interface ReleaseRow {
  id: string
  version: string
  executableName: string
  executableSha256: string
  executableSize: number | string
  executableObjectKey: string
  zipName: string
  zipSha256: string
  zipSize: number | string
  zipObjectKey: string
  createdBy: string
  createdAt: Date | string
  current: boolean
}

const SELECT_RELEASE = `select r.id, r.version, r.executable_name as "executableName",
  r.executable_sha256 as "executableSha256", r.executable_size as "executableSize",
  r.executable_object_key as "executableObjectKey", r.zip_name as "zipName",
  r.zip_sha256 as "zipSha256", r.zip_size as "zipSize", r.zip_object_key as "zipObjectKey",
  r.created_by as "createdBy", r.created_at as "createdAt", (c.release_id = r.id) as "current"
  from client_package_releases r left join client_package_current c on c.tenant_id = r.tenant_id
  where r.tenant_id = $1`

function releaseDto(row: ReleaseRow): PackageReleaseDto {
  return {
    id: row.id,
    version: row.version,
    executableName: row.executableName,
    executableSha256: row.executableSha256,
    executableSize: Number(row.executableSize),
    zipName: row.zipName,
    zipSha256: row.zipSha256,
    zipSize: Number(row.zipSize),
    createdBy: row.createdBy,
    createdAt: new Date(row.createdAt).toISOString(),
    current: row.current === true,
  }
}

function validateOptions(options: SimplePackageServiceOptions): void {
  let url: URL
  try { url = new URL(options.managementUrl) } catch { throw new Error('CLIENT_PACKAGE_OPTIONS_INVALID') }
  const usages = new Set(options.signingKeys.map((key) => key.usage))
  if (!options.tenantId || url.protocol !== 'https:' || url.origin !== options.managementUrl ||
      !SHA256.test(options.trustAnchorSha256) || !Number.isSafeInteger(options.maxExecutableBytes) ||
      options.maxExecutableBytes < 1 || !Number.isSafeInteger(options.maxArchiveBytes) ||
      options.maxArchiveBytes < options.maxExecutableBytes || options.signingKeys.length !== 3 ||
      usages.size !== 3 || [...REQUIRED_KEY_USAGES].some((usage) => !usages.has(usage)) ||
      options.signingKeys.some((key) => key.algorithm !== 'ed25519' || !key.keyId || !key.publicKeyPem)) {
    throw new Error('CLIENT_PACKAGE_OPTIONS_INVALID')
  }
}

async function writeArchive(outputPath: string, executablePath: string, executableName: string,
    bootstrap: Buffer, maximumBytes: number): Promise<void> {
  const archive = archiver('zip', { store: true, forceZip64: false })
  const sink = createWriteStream(outputPath, { flags: 'wx', mode: 0o600 })
  const completed = new Promise<void>((resolve, reject) => {
    sink.once('close', resolve)
    sink.once('error', reject)
    archive.once('error', reject)
  })
  try {
    archive.pipe(sink)
    archive.file(executablePath, { name: executableName })
    archive.append(bootstrap, { name: 'PersonalSafer-bootstrap.json' })
    await archive.finalize()
    await completed
    const handle = await open(outputPath, 'r+')
    try {
      await handle.sync()
      const metadata = await handle.stat()
      if (!metadata.isFile() || metadata.size < 1 || metadata.size > maximumBytes) {
        throw new Error('CLIENT_PACKAGE_ARCHIVE_TOO_LARGE')
      }
    } finally { await handle.close() }
  } finally { archive.destroy() }
}

export class SimplePackageService {
  private readonly database: Database
  private readonly store: ClientReleaseStore
  private readonly options: SimplePackageServiceOptions
  private readonly now: () => Date
  private archiveFailureForTest?: Error

  constructor(database: Database, store: ClientReleaseStore, options: SimplePackageServiceOptions) {
    validateOptions(options)
    this.database = database
    this.store = store
    this.options = options
    this.now = options.now ?? (() => new Date())
  }

  setArchiveFailureForTest(error: Error): void { this.archiveFailureForTest = error }

  async publish(input: { tempName: string; executableName: string } & PackageAuditContext): Promise<PackageReleaseDto> {
    const matched = INSTALLER_NAME.exec(input.executableName)
    if (!matched?.[1]) {
      await this.store.discardTemp(input.tempName)
      throw new Error('CLIENT_PACKAGE_FILENAME_INVALID')
    }
    const version = matched[1]
    await this.store.assertCapacity(this.options.maxExecutableBytes + this.options.maxArchiveBytes + 1024 * 1024 * 1024)
    let executablePrepared: PreparedReleaseObject | undefined
    let archivePrepared: PreparedReleaseObject | undefined
    let archiveTempName: string | undefined
    try {
      executablePrepared = await this.store.prepare(input.tempName, this.options.maxExecutableBytes)
      const executable = await this.store.publishPrepared(executablePrepared)
      executablePrepared = undefined
      const bootstrap = Buffer.from(JSON.stringify({
        version: 1,
        managementUrl: this.options.managementUrl,
        tenantId: this.options.tenantId,
        trustAnchorSha256: this.options.trustAnchorSha256,
        signingKeys: this.options.signingKeys,
      }), 'utf8')
      if (bootstrap.length > 64 * 1024) throw new Error('CLIENT_PACKAGE_BOOTSTRAP_TOO_LARGE')
      archiveTempName = this.store.createTempName()
      const archivePath = this.store.tempPath(archiveTempName)
      await this.store.withStoredObject(executable.objectKey, executable.sha256, executable.size,
        async (executablePath) => {
          if (this.archiveFailureForTest) throw this.archiveFailureForTest
          await writeArchive(archivePath, executablePath, input.executableName, bootstrap, this.options.maxArchiveBytes)
        })
      archivePrepared = await this.store.prepare(archiveTempName, this.options.maxArchiveBytes)
      archiveTempName = undefined
      const archive = await this.store.publishPrepared(archivePrepared)
      archivePrepared = undefined
      return await this.insertAndActivate(version, input.executableName, executable, archive, bootstrap, input)
    } finally {
      if (executablePrepared) await this.store.discardPrepared(executablePrepared)
      if (archivePrepared) await this.store.discardPrepared(archivePrepared)
      if (archiveTempName) await this.store.discardTemp(archiveTempName)
    }
  }

  async list(): Promise<PackageReleaseDto[]> {
    const result = await this.database.query<ReleaseRow>(`${SELECT_RELEASE} order by r.created_at desc, r.id desc`,
      [this.options.tenantId])
    return result.rows.map(releaseDto)
  }

  async current(): Promise<PackageReleaseDto | null> {
    const result = await this.database.query<ReleaseRow>(`${SELECT_RELEASE} and c.release_id = r.id`,
      [this.options.tenantId])
    return result.rows[0] ? releaseDto(result.rows[0]) : null
  }

  async activate(id: string, audit: PackageAuditContext): Promise<PackageReleaseDto> {
    if (!UUID.test(id)) throw new Error('CLIENT_PACKAGE_ID_INVALID')
    const client = await this.database.connect()
    try {
      await client.query('begin')
      const selected = await client.query<ReleaseRow>(`${SELECT_RELEASE} and r.id = $2 for update`,
        [this.options.tenantId, id])
      const row = selected.rows[0]
      if (!row) throw new Error('CLIENT_PACKAGE_NOT_FOUND')
      await client.query(`insert into client_package_current(tenant_id, release_id, updated_by, updated_at)
        values($1, $2, $3, $4) on conflict(tenant_id) do update set release_id = excluded.release_id,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      [this.options.tenantId, id, audit.actorId, this.now().toISOString()])
      await new AuditRepository(client).append({
        actorId: audit.actorId, action: 'client_package.activate', targetType: 'client_package_release',
        targetId: id, outcome: 'success', ipAddress: audit.sourceIp,
        details: { version: row.version, executableSha256: row.executableSha256, zipSha256: row.zipSha256 },
      })
      await client.query('commit')
      return { ...releaseDto(row), current: true }
    } catch (error) {
      await client.query('rollback').catch(() => undefined)
      throw error
    } finally { client.release() }
  }

  async openCurrent(): Promise<{ dto: PackageReleaseDto; stream: ReadStream }> {
    const result = await this.database.query<ReleaseRow>(`${SELECT_RELEASE} and c.release_id = r.id`,
      [this.options.tenantId])
    const row = result.rows[0]
    if (!row) throw new Error('CLIENT_PACKAGE_NOT_FOUND')
    const stream = await this.store.withStoredObject(row.zipObjectKey, row.zipSha256, Number(row.zipSize),
      async (path) => createReadStream(path))
    return { dto: releaseDto(row), stream }
  }

  private async insertAndActivate(version: string, executableName: string, executable: StoredReleaseObject,
      archive: StoredReleaseObject, bootstrap: Buffer, audit: PackageAuditContext): Promise<PackageReleaseDto> {
    const client = await this.database.connect()
    const id = randomUUID()
    const createdAt = this.now().toISOString()
    const zipName = `PersonalSafer-${version}.zip`
    try {
      await client.query('begin')
      await client.query(`insert into client_package_releases(
        id, tenant_id, version, executable_name, executable_sha256, executable_size,
        executable_object_key, zip_name, zip_sha256, zip_size, zip_object_key,
        bootstrap_json, created_by, created_at
      ) values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,$14)`, [
        id, this.options.tenantId, version, executableName, executable.sha256, executable.size,
        executable.objectKey, zipName, archive.sha256, archive.size, archive.objectKey,
        bootstrap.toString('utf8'), audit.actorId, createdAt,
      ])
      await client.query(`insert into client_package_current(tenant_id, release_id, updated_by, updated_at)
        values($1, $2, $3, $4) on conflict(tenant_id) do update set release_id = excluded.release_id,
        updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      [this.options.tenantId, id, audit.actorId, createdAt])
      await new AuditRepository(client).append({
        actorId: audit.actorId, action: 'client_package.publish', targetType: 'client_package_release',
        targetId: id, outcome: 'success', ipAddress: audit.sourceIp,
        details: { version, executableSha256: executable.sha256, executableSize: executable.size,
          zipSha256: archive.sha256, zipSize: archive.size },
      })
      const retained = await client.query<{ id: string }>(`select id from client_package_releases
        where tenant_id = $1 order by created_at desc, id desc`, [this.options.tenantId])
      for (const stale of retained.rows.slice(3)) {
        await client.query(`delete from client_package_releases where tenant_id = $1 and id = $2
          and id <> (select release_id from client_package_current where tenant_id = $1)`,
        [this.options.tenantId, stale.id])
      }
      await client.query('commit')
      return {
        id, version, executableName, executableSha256: executable.sha256, executableSize: executable.size,
        zipName, zipSha256: archive.sha256, zipSize: archive.size, createdBy: audit.actorId,
        createdAt, current: true,
      }
    } catch (error) {
      await client.query('rollback').catch(() => undefined)
      if ((error as { code?: string }).code === '23505' || (error instanceof Error && /duplicate key/iu.test(error.message))) {
        throw new Error('CLIENT_PACKAGE_DUPLICATE')
      }
      throw error
    } finally { client.release() }
  }
}
