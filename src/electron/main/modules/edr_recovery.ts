import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, statSync } from 'node:fs'
import { basename, isAbsolute, join, relative, resolve } from 'node:path'
import { EDR_SCHEMA_VERSION, type EdrBoundedValue, type EdrRecoveryRecord } from './edr_types'
import { EdrResponseStore } from './edr_response_store'

export interface EdrFileIdentity extends Record<string, EdrBoundedValue> {
  device: string
  fileId: string
  size: string
  mtimeNs: string
  sha256: string
}

interface RecoveryDependencies {
  store: EdrResponseStore
  quarantineRoot: string
  beforeMove?: () => void
  rollbackPersistence?: (input: PersistenceRollbackInput) => Promise<{ success: boolean; digest: string }>
}

interface FileQuarantineInput {
  responseId: string
  incidentId: string
  findingId: string
  sourcePath: string
  actorProcessKey: string
  policyGeneration: number
  expectedIdentity: EdrFileIdentity
  detectedSha256?: string
}

export interface PersistenceRollbackInput {
  responseId: string
  incidentId: string
  findingId: string
  actorProcessKey: string
  policyGeneration: number
  targetKind: 'registry' | 'scheduled_task'
  normalizedTarget: string
  originalType: string
  originalValueDigest: string
  aclDigest: string
  trustedBlob: boolean
  encryptedBlobRef: string
}

export class EdrRecoveryExecutor {
  private readonly quarantineRoot: string

  constructor(private readonly dependencies: RecoveryDependencies) {
    this.quarantineRoot = resolve(dependencies.quarantineRoot)
    mkdirSync(this.quarantineRoot, { recursive: true })
  }

  inspectFile(path: string): EdrFileIdentity {
    const normalized = resolve(path)
    const stat = statSync(normalized, { bigint: true })
    if (!stat.isFile()) throw new Error('EDR_FILE_NOT_REGULAR')
    return {
      device: stat.dev.toString(),
      fileId: stat.ino.toString(),
      size: stat.size.toString(),
      mtimeNs: stat.mtimeNs.toString(),
      sha256: createHash('sha256').update(readFileSync(normalized)).digest('hex'),
    }
  }

  async quarantineFile(input: FileQuarantineInput): Promise<{ success: boolean; quarantinePath: string; sha256: string }> {
    const existing = this.dependencies.store.listRecovery().find((record) => record.responseId === input.responseId && record.targetKind === 'file')
    if (existing) {
      const quarantinePath = String(existing.fileIdentity.quarantinePath || '')
      if (!quarantinePath || !existsSync(quarantinePath)) throw new Error('EDR_QUARANTINE_RESULT_MISSING')
      const actual = this.inspectFile(quarantinePath)
      if (actual.sha256 !== existing.fileIdentity.sha256 || actual.fileId !== existing.fileIdentity.fileId ||
          actual.device !== existing.fileIdentity.device || actual.size !== existing.fileIdentity.size ||
          (input.detectedSha256 !== undefined && actual.sha256 !== input.detectedSha256)) {
        throw new Error('EDR_QUARANTINE_IDENTITY_CHANGED')
      }
      return { success: true, quarantinePath, sha256: String(existing.fileIdentity.sha256 || '') }
    }
    const sourcePath = resolve(input.sourcePath)
    if (!isAbsolute(input.sourcePath) || this.isInside(this.quarantineRoot, sourcePath)) throw new Error('EDR_QUARANTINE_PATH_INVALID')
    const current = this.inspectFile(sourcePath)
    if (input.detectedSha256 !== undefined && (!/^[a-f0-9]{64}$/u.test(input.detectedSha256) ||
        current.sha256 !== input.detectedSha256)) throw new Error('EDR_DETECTED_CONTENT_MISMATCH')
    if (JSON.stringify(current) !== JSON.stringify(input.expectedIdentity)) throw new Error('EDR_FILE_IDENTITY_MISMATCH')
    const directory = join(this.quarantineRoot, this.safeId(input.responseId))
    mkdirSync(directory, { recursive: false })
    const quarantinePath = join(directory, basename(sourcePath))
    const recovery: EdrRecoveryRecord = {
      schemaVersion: EDR_SCHEMA_VERSION,
      recoveryId: `recovery-${input.responseId}`,
      responseId: input.responseId,
      incidentId: input.incidentId,
      findingId: input.findingId,
      targetKind: 'file',
      normalizedTarget: sourcePath.toLowerCase(),
      originalType: 'file',
      originalValueDigest: current.sha256,
      aclDigest: '',
      actorProcessKey: input.actorProcessKey,
      policyGeneration: input.policyGeneration,
      fileIdentity: { ...current, quarantinePath },
      createdAtMs: Date.now(),
      restoredAtMs: 0,
      validationState: 'pending',
    }
    this.dependencies.store.appendRecovery(recovery)
    this.dependencies.beforeMove?.()
    renameSync(sourcePath, quarantinePath)
    const moved = this.inspectFile(quarantinePath)
    if (moved.sha256 !== current.sha256 || moved.size !== current.size || moved.fileId !== current.fileId || moved.device !== current.device) {
      throw new Error('EDR_QUARANTINE_POST_MOVE_IDENTITY_MISMATCH')
    }
    return { success: true, quarantinePath, sha256: moved.sha256 }
  }

  async rollbackPersistence(input: PersistenceRollbackInput): Promise<{ success: boolean; digest: string }> {
    if (!input.trustedBlob || !/^blob-[A-Za-z0-9._-]+$/.test(input.encryptedBlobRef)) throw new Error('EDR_RECOVERY_BLOB_UNTRUSTED')
    if (!/^[a-f0-9]{64}$/i.test(input.originalValueDigest) || !/^[a-f0-9]{64}$/i.test(input.aclDigest)) throw new Error('EDR_RECOVERY_DIGEST_INVALID')
    const adapter = this.dependencies.rollbackPersistence
    if (!adapter) throw new Error('EDR_PERSISTENCE_ROLLBACK_UNSUPPORTED')
    const recovery: EdrRecoveryRecord = {
      schemaVersion: EDR_SCHEMA_VERSION,
      recoveryId: `recovery-${input.responseId}`,
      responseId: input.responseId,
      incidentId: input.incidentId,
      findingId: input.findingId,
      targetKind: input.targetKind,
      normalizedTarget: input.normalizedTarget.toLowerCase().slice(0, 2048),
      originalType: input.originalType.slice(0, 64),
      originalValueDigest: input.originalValueDigest.toLowerCase(),
      aclDigest: input.aclDigest.toLowerCase(),
      actorProcessKey: input.actorProcessKey,
      policyGeneration: input.policyGeneration,
      fileIdentity: { encryptedBlobRef: input.encryptedBlobRef },
      createdAtMs: Date.now(),
      restoredAtMs: 0,
      validationState: 'pending',
    }
    this.dependencies.store.appendRecovery(recovery)
    return adapter(input)
  }

  private isInside(parent: string, candidate: string): boolean {
    const value = relative(parent, candidate)
    return value === '' || (!value.startsWith('..') && !isAbsolute(value))
  }

  private safeId(value: string): string {
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(value)) throw new Error('EDR_RESPONSE_ID_INVALID')
    return value
  }
}
