import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import {
  closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync,
} from 'node:fs'
import { dirname, join } from 'node:path'

const STORE_VERSION = 1
const RETENTION_MS = 90 * 24 * 60 * 60_000
const MAX_REPLAY_ENTRIES = 10_000
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/u

interface ReplayEntry {
  nonce: string
  consumedAt: string
  expiresAt: string
}

interface ReplayEnvelope {
  version: 1
  updatedAt: string
  entries: ReplayEntry[]
  checksum: string
}

export interface UninstallReplayStoreOptions {
  path?: string
  now?: () => number
  applyAcl?: (path: string) => void
  maximumEntries?: number
}

function checksum(value: Omit<ReplayEnvelope, 'checksum'>): string {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex')
}

function validIso(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value
}

function defaultReplayPath(): string {
  return join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'maintenance',
    'used-authorizations.json')
}

function defaultApplyAcl(path: string): void {
  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  execFileSync(icacls, [path, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', '/C', '/Q'], {
    windowsHide: true,
    stdio: 'ignore',
    timeout: 10_000,
  })
}

export class UninstallReplayStore {
  private readonly path: string
  private readonly backupPath: string
  private readonly now: () => number
  private readonly applyAcl: (path: string) => void
  private readonly maximumEntries: number
  private entries = new Map<string, ReplayEntry>()

  constructor(options: UninstallReplayStoreOptions = {}) {
    this.path = options.path || defaultReplayPath()
    this.backupPath = join(dirname(this.path), 'used-authorizations.backup.json')
    this.now = options.now || Date.now
    this.applyAcl = options.applyAcl || defaultApplyAcl
    this.maximumEntries = options.maximumEntries ?? MAX_REPLAY_ENTRIES
    if (!Number.isSafeInteger(this.maximumEntries) || this.maximumEntries < 1 ||
        this.maximumEntries > MAX_REPLAY_ENTRIES) throw new Error('UNINSTALL_REPLAY_STORE_BOUND_INVALID')
    this.load()
  }

  has(nonce: string): boolean {
    this.requireNonce(nonce)
    this.prune()
    return this.entries.has(nonce)
  }

  consume(nonce: string, expiresAt: string): true {
    this.requireNonce(nonce)
    if (!validIso(expiresAt) || Date.parse(expiresAt) <= this.now()) {
      throw new Error('UNINSTALL_AUTHORIZATION_EXPIRED')
    }
    this.prune()
    if (this.entries.has(nonce)) throw new Error('UNINSTALL_AUTHORIZATION_REPLAY')
    if (this.entries.size >= this.maximumEntries) throw new Error('UNINSTALL_REPLAY_STORE_CAPACITY')
    const consumedAt = new Date(this.now()).toISOString()
    this.entries.set(nonce, { nonce, consumedAt, expiresAt })
    try {
      this.persist()
    } catch (error) {
      this.entries.delete(nonce)
      throw error
    }
    return true
  }

  prepare(): void {
    this.prune()
    if (this.entries.size >= this.maximumEntries) throw new Error('UNINSTALL_REPLAY_STORE_CAPACITY')
    this.persist()
    if (!this.read(this.path) || !this.read(this.backupPath)) {
      throw new Error('UNINSTALL_REPLAY_STORE_PREFLIGHT_FAILED')
    }
  }

  size(): number {
    this.prune()
    return this.entries.size
  }

  private requireNonce(nonce: string): void {
    if (typeof nonce !== 'string' || !NONCE_PATTERN.test(nonce)) throw new Error('UNINSTALL_NONCE_INVALID')
  }

  private prune(): void {
    const now = this.now()
    const cutoff = now - RETENTION_MS
    for (const [nonce, entry] of this.entries) {
      if (Date.parse(entry.consumedAt) < cutoff && Date.parse(entry.expiresAt) <= now) {
        this.entries.delete(nonce)
      }
    }
  }

  private load(): void {
    const existing = [this.path, this.backupPath].filter(existsSync)
    if (existing.length === 0) return
    const valid = existing.map((path) => ({ path, value: this.read(path) }))
      .filter((item): item is { path: string; value: ReplayEnvelope } => item.value !== null)
      .sort((left, right) => Date.parse(right.value.updatedAt) - Date.parse(left.value.updatedAt))
    if (valid.length === 0) throw new Error('UNINSTALL_REPLAY_STORE_CORRUPT')
    this.entries = new Map(valid[0]!.value.entries.map((entry) => [entry.nonce, entry]))
    this.prune()
    if (this.entries.size > this.maximumEntries) throw new Error('UNINSTALL_REPLAY_STORE_CAPACITY')
    if (valid.length !== 2 || valid[0]!.path !== this.path) this.persist()
  }

  private read(path: string): ReplayEnvelope | null {
    try {
      const value = JSON.parse(readFileSync(path, 'utf8')) as ReplayEnvelope
      if (value?.version !== STORE_VERSION || !validIso(value.updatedAt) || !Array.isArray(value.entries) ||
          typeof value.checksum !== 'string' || !/^[a-f0-9]{64}$/u.test(value.checksum) ||
          value.entries.length > MAX_REPLAY_ENTRIES || value.entries.some((entry) =>
            !entry || typeof entry.nonce !== 'string' || !NONCE_PATTERN.test(entry.nonce) ||
            !validIso(entry.consumedAt) || !validIso(entry.expiresAt))) return null
      const unsigned = { version: value.version, updatedAt: value.updatedAt, entries: value.entries }
      if (checksum(unsigned) !== value.checksum || new Set(value.entries.map((entry) => entry.nonce)).size !== value.entries.length) {
        return null
      }
      return value
    } catch {
      return null
    }
  }

  private persist(): void {
    mkdirSync(dirname(this.path), { recursive: true })
    const unsigned = {
      version: STORE_VERSION as 1,
      updatedAt: new Date(this.now()).toISOString(),
      entries: [...this.entries.values()].sort((left, right) => left.nonce.localeCompare(right.nonce)),
    }
    const content = `${JSON.stringify({ ...unsigned, checksum: checksum(unsigned) })}\n`
    this.atomicWrite(this.backupPath, content)
    this.atomicWrite(this.path, content)
  }

  private atomicWrite(path: string, content: string): void {
    const temporary = `${path}.${process.pid}.${Date.now()}.tmp`
    try {
      const descriptor = openSync(temporary, 'wx', 0o600)
      try {
        writeSync(descriptor, content, undefined, 'utf8')
        fsyncSync(descriptor)
      } finally {
        closeSync(descriptor)
      }
      this.applyAcl(temporary)
      renameSync(temporary, path)
      this.applyAcl(path)
    } finally {
      rmSync(temporary, { force: true })
    }
  }
}
