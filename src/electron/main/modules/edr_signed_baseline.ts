import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs'
import { join } from 'node:path'

export const EDR_BASELINE_FAMILIES = [
  'service', 'driver', 'autorun', 'com', 'office_addin', 'browser_extension', 'firewall_rule',
] as const
export type EdrBaselineFamily = typeof EDR_BASELINE_FAMILIES[number]

export interface EdrBaselineItem {
  id: string
  family: EdrBaselineFamily
  digest: string
  recoveryBlob?: string
  encryptedBlobRef?: string
  aclDigest?: string
  originalType?: string
}

export interface EdrPersistenceBaseline {
  generation: number
  capturedAtMs: number
  items: EdrBaselineItem[]
}

interface BaselineCrypto {
  sealKey: (value: Buffer) => string
  unsealKey: (value: string) => Buffer
}

interface BaselineEnvelope extends EdrPersistenceBaseline {
  schemaVersion: 1
  hmacSha256: string
}

const FAMILY_SET = new Set<string>(EDR_BASELINE_FAMILIES)

export class EdrSignedBaselineStore {
  private readonly primaryPath: string
  private readonly backupPath: string
  private readonly keyPath: string
  private readonly keyBackupPath: string
  private readonly recoveryRoot: string
  private readonly key: Buffer
  private state: 'active' | 'degraded' = 'active'
  private details = 'Signed persistence baseline store ready'

  constructor(root: string, private readonly crypto: BaselineCrypto) {
    mkdirSync(root, { recursive: true })
    this.primaryPath = join(root, 'persistence-baseline.json')
    this.backupPath = join(root, 'persistence-baseline.backup.json')
    this.keyPath = join(root, 'persistence-baseline.key')
    this.keyBackupPath = join(root, 'persistence-baseline.key.backup')
    this.recoveryRoot = join(root, 'recovery-blobs')
    mkdirSync(this.recoveryRoot, { recursive: true })
    this.key = this.loadOrCreateKey()
  }

  load(): EdrPersistenceBaseline | undefined {
    const existing = [this.primaryPath, this.backupPath].filter(existsSync)
    if (!existing.length) return undefined
    const valid = existing.map((path) => ({ path, value: this.readEnvelope(path) }))
      .filter((item): item is { path: string; value: BaselineEnvelope } => Boolean(item.value))
      .sort((left, right) => right.value.generation - left.value.generation || right.value.capturedAtMs - left.value.capturedAtMs)
    if (!valid.length) throw new Error('EDR_SIGNED_BASELINE_CORRUPT')
    if (valid.length !== existing.length || valid[0].path !== this.primaryPath) {
      this.state = 'degraded'
      this.details = 'Recovered signed persistence baseline from redundant copy'
    }
    const { schemaVersion: _schemaVersion, hmacSha256: _hmac, ...baseline } = valid[0].value
    for (const item of baseline.items) {
      if (!item.encryptedBlobRef) continue
      try {
        this.readRecoveryBlob(item.encryptedBlobRef)
      } catch {
        this.state = 'degraded'
        this.details = 'Signed baseline is valid but persistence recovery material is unavailable'
        break
      }
    }
    return structuredClone(baseline)
  }

  save(value: EdrPersistenceBaseline): void {
    const normalized = this.validate({
      ...value,
      items: value.items.map((item) => this.materializeRecoveryBlob(item)),
    })
    const unsigned = { schemaVersion: 1 as const, ...normalized }
    const envelope: BaselineEnvelope = { ...unsigned, hmacSha256: this.sign(unsigned) }
    const content = `${JSON.stringify(envelope)}\n`
    this.atomicWrite(this.backupPath, content)
    this.atomicWrite(this.primaryPath, content)
    this.state = 'active'
    this.details = `Signed persistence baseline generation ${normalized.generation} saved`
  }

  health(): { state: 'active' | 'degraded'; details: string } {
    return { state: this.state, details: this.details }
  }

  readRecoveryBlob(reference: string): Buffer {
    if (!/^blob-[a-f0-9]{64}$/.test(reference)) throw new Error('EDR_RECOVERY_BLOB_REFERENCE_INVALID')
    const path = join(this.recoveryRoot, reference)
    if (!existsSync(path)) throw new Error('EDR_RECOVERY_BLOB_MISSING')
    const value = readFileSync(path)
    if (!value.length || value.length > 256 * 1024 ||
        createHash('sha256').update(value).digest('hex') !== reference.slice(5)) {
      throw new Error('EDR_RECOVERY_BLOB_CORRUPT')
    }
    return value
  }

  private loadOrCreateKey(): Buffer {
    const paths = [this.keyPath, this.keyBackupPath].filter(existsSync)
    for (const path of paths) {
      try {
        const key = this.crypto.unsealKey(readFileSync(path, 'utf8').trim())
        if (Buffer.isBuffer(key) && key.length === 32) {
          if (path !== this.keyPath) {
            this.state = 'degraded'
            this.details = 'Recovered DPAPI-sealed baseline key from redundant copy'
          }
          return Buffer.from(key)
        }
      } catch {}
    }
    if (paths.length) throw new Error('EDR_BASELINE_KEY_CORRUPT')
    const key = randomBytes(32)
    const sealed = `${this.crypto.sealKey(key)}\n`
    this.atomicWrite(this.keyBackupPath, sealed)
    this.atomicWrite(this.keyPath, sealed)
    return key
  }

  private readEnvelope(path: string): BaselineEnvelope | null {
    try {
      const value = JSON.parse(readFileSync(path, 'utf8')) as BaselineEnvelope
      const normalized = this.validate(value)
      if (value.schemaVersion !== 1 || !/^[a-f0-9]{64}$/.test(value.hmacSha256)) return null
      const unsigned = { schemaVersion: 1 as const, ...normalized }
      const expected = Buffer.from(this.sign(unsigned), 'hex')
      const actual = Buffer.from(value.hmacSha256, 'hex')
      return expected.length === actual.length && timingSafeEqual(expected, actual) ? { ...unsigned, hmacSha256: value.hmacSha256 } : null
    } catch {
      return null
    }
  }

  private validate(value: EdrPersistenceBaseline): EdrPersistenceBaseline {
    if (!Number.isInteger(value?.generation) || value.generation < 1 || !Number.isFinite(value?.capturedAtMs) ||
        value.capturedAtMs <= 0 || !Array.isArray(value?.items) || value.items.length > 65_536) {
      throw new Error('EDR_SIGNED_BASELINE_INVALID')
    }
    const items = value.items.map((item) => ({
      id: String(item?.id || '').slice(0, 1024),
      family: item?.family,
      digest: String(item?.digest || '').toLowerCase(),
      ...(typeof item?.encryptedBlobRef === 'string' ? { encryptedBlobRef: item.encryptedBlobRef } : {}),
      ...(typeof item?.aclDigest === 'string' ? { aclDigest: item.aclDigest.toLowerCase() } : {}),
      ...(typeof item?.originalType === 'string' ? { originalType: item.originalType.slice(0, 64) } : {}),
    })) as EdrBaselineItem[]
    if (items.some((item) => !item.id || !FAMILY_SET.has(item.family) || !/^[a-f0-9]{64}$/.test(item.digest) ||
        (item.encryptedBlobRef !== undefined && !/^blob-[a-f0-9]{64}$/.test(item.encryptedBlobRef))) ||
        items.some((item) => item.aclDigest !== undefined && !/^[a-f0-9]{64}$/.test(item.aclDigest)) ||
        new Set(items.map((item) => `${item.family}\0${item.id.toLowerCase()}`)).size !== items.length) {
      throw new Error('EDR_SIGNED_BASELINE_INVALID')
    }
    if (new Set(items.map((item) => item.family)).size !== EDR_BASELINE_FAMILIES.length) {
      throw new Error('EDR_SIGNED_BASELINE_FAMILIES_INCOMPLETE')
    }
    return { generation: value.generation, capturedAtMs: value.capturedAtMs, items }
  }

  private materializeRecoveryBlob(item: EdrBaselineItem): EdrBaselineItem {
    if (typeof item.recoveryBlob !== 'string') return item
    const value = Buffer.from(item.recoveryBlob, 'base64')
    if (!value.length || value.length > 256 * 1024 || value.toString('base64') !== item.recoveryBlob) {
      throw new Error('EDR_RECOVERY_BLOB_INVALID')
    }
    const reference = `blob-${createHash('sha256').update(value).digest('hex')}`
    const path = join(this.recoveryRoot, reference)
    if (!existsSync(path)) this.atomicWrite(path, value)
    const { recoveryBlob: _recoveryBlob, ...persisted } = item
    return { ...persisted, encryptedBlobRef: reference }
  }

  private sign(value: unknown): string {
    return createHmac('sha256', this.key).update(JSON.stringify(value), 'utf8').digest('hex')
  }

  private atomicWrite(path: string, content: string | Buffer): void {
    const temporary = `${path}.${process.pid}.${Date.now()}.tmp`
    const fd = openSync(temporary, 'w')
    try {
      if (typeof content === 'string') writeSync(fd, content, undefined, 'utf8')
      else writeSync(fd, content)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    rmSync(path, { force: true })
    renameSync(temporary, path)
  }
}
