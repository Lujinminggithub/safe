import { createHash } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, truncateSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import { EDR_RESPONSE_ACTIONS, EDR_RESPONSE_STATES, EDR_SCHEMA_VERSION, type EdrCapabilityState, type EdrRecoveryRecord, type EdrResponseRecord, type EdrResponseState } from './edr_types'

interface ResponseStoreIo {
  appendAndSync(path: string, content: string): void
}

interface ResponseStoreOptions {
  io?: ResponseStoreIo
  now?: () => number
  maxAgeMs?: number
}

interface JournalLine<T> {
  schemaVersion: number
  checksum: string
  record: T
}

interface ResponseSnapshot {
  schemaVersion: number
  updatedAtMs: number
  transitions: EdrResponseRecord[]
  recovery: EdrRecoveryRecord[]
  checksum: string
}

const TERMINAL_STATES = new Set<EdrResponseState>(['succeeded', 'failed', 'recovered'])
const NEXT_STATES: Record<EdrResponseState, Set<EdrResponseState>> = {
  requested: new Set(['authorized', 'failed']),
  authorized: new Set(['executing', 'failed', 'recovered']),
  executing: new Set(['executing', 'succeeded', 'failed', 'recovered']),
  succeeded: new Set(),
  failed: new Set(),
  recovered: new Set(),
}

function appendAndSync(path: string, content: string): void {
  const fd = openSync(path, 'a')
  try {
    writeSync(fd, content, undefined, 'utf8')
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

export class EdrResponseStore {
  private readonly responsePath: string
  private readonly recoveryPath: string
  private readonly io: ResponseStoreIo
  private readonly now: () => number
  private readonly maxAgeMs: number
  private readonly snapshotPath: string
  private readonly snapshotBackupPath: string
  private transitions: EdrResponseRecord[] = []
  private recovery: EdrRecoveryRecord[] = []
  private state: EdrCapabilityState = 'active'
  private details = 'Durable response and recovery journals ready'

  constructor(root: string, options: ResponseStoreOptions = {}) {
    mkdirSync(root, { recursive: true })
    this.responsePath = join(root, 'responses.jsonl')
    this.recoveryPath = join(root, 'recovery.jsonl')
    this.snapshotPath = join(root, 'response.snapshot.json')
    this.snapshotBackupPath = join(root, 'response.snapshot.backup.json')
    this.io = options.io || { appendAndSync }
    this.now = options.now || Date.now
    this.maxAgeMs = Math.max(1, options.maxAgeMs || 180 * 24 * 60 * 60 * 1000)
    const snapshot = this.loadSnapshot()
    this.transitions = this.deduplicateTransitions([
      ...(snapshot?.transitions || []),
      ...this.loadJournal(this.responsePath, this.validResponse.bind(this), 'EDR_RESPONSE_STORE_CORRUPT'),
    ])
    this.recovery = this.deduplicateRecovery([
      ...(snapshot?.recovery || []),
      ...this.loadJournal(this.recoveryPath, this.validRecovery.bind(this), 'EDR_RECOVERY_STORE_CORRUPT'),
    ])
    this.validateReplay()
  }

  appendTransition(record: EdrResponseRecord): EdrResponseRecord {
    if (!this.validResponse(record)) throw new Error('EDR_RESPONSE_RECORD_INVALID')
    const current = [...this.transitions].reverse().find((item) => item.responseId === record.responseId)
    if (current) {
      this.assertIdentity(current, record)
      if (record.state === current.state && record.attempts === current.attempts) return structuredClone(current)
      if (!NEXT_STATES[current.state].has(record.state)) throw new Error('EDR_RESPONSE_TRANSITION_INVALID')
      if (record.attempts < current.attempts) throw new Error('EDR_RESPONSE_ATTEMPT_ROLLBACK')
    } else if (record.state !== 'requested' || record.attempts !== 0) {
      throw new Error('EDR_RESPONSE_TRANSITION_INVALID')
    }
    this.appendRecord(this.responsePath, record)
    this.transitions.push(structuredClone(record))
    return structuredClone(record)
  }

  appendRecovery(record: EdrRecoveryRecord): EdrRecoveryRecord {
    if (!this.validRecovery(record)) throw new Error('EDR_RECOVERY_RECORD_INVALID')
    const existing = this.recovery.find((item) => item.recoveryId === record.recoveryId)
    if (existing) {
      if (JSON.stringify(existing) !== JSON.stringify(record)) throw new Error('EDR_RECOVERY_ID_CONFLICT')
      return structuredClone(existing)
    }
    this.appendRecord(this.recoveryPath, record)
    this.recovery.push(structuredClone(record))
    return structuredClone(record)
  }

  listTransitions(): EdrResponseRecord[] {
    return structuredClone(this.transitions)
  }

  listRecovery(): EdrRecoveryRecord[] {
    return structuredClone(this.recovery)
  }

  getIncomplete(): EdrResponseRecord[] {
    const latest = new Map<string, EdrResponseRecord>()
    for (const record of this.transitions) latest.set(record.responseId, record)
    return Array.from(latest.values()).filter((record) => !TERMINAL_STATES.has(record.state)).map((record) => structuredClone(record))
  }

  health(): { state: EdrCapabilityState; details: string } {
    return { state: this.state, details: this.details }
  }

  compact(): void {
    const cutoff = this.now() - this.maxAgeMs
    const latest = new Map<string, EdrResponseRecord>()
    for (const record of this.transitions) latest.set(record.responseId, record)
    const retainedIds = new Set(Array.from(latest.values())
      .filter((record) => !TERMINAL_STATES.has(record.state) || record.updatedAtMs >= cutoff)
      .map((record) => record.responseId))
    const transitions = this.transitions.filter((record) => retainedIds.has(record.responseId))
    const recovery = this.recovery.filter((record) => retainedIds.has(record.responseId) ||
      Math.max(record.createdAtMs, record.restoredAtMs) >= cutoff)
    this.writeSnapshot(transitions, recovery)
    this.atomicWrite(this.responsePath, '')
    this.atomicWrite(this.recoveryPath, '')
    this.transitions = transitions
    this.recovery = recovery
  }

  private appendRecord<T>(path: string, record: T): void {
    const unsigned = { schemaVersion: EDR_SCHEMA_VERSION, record }
    const line: JournalLine<T> = { ...unsigned, checksum: this.digest(unsigned) }
    try {
      this.io.appendAndSync(path, `${JSON.stringify(line)}\n`)
    } catch (error: any) {
      const code = String(error?.code || error?.message || error)
      this.state = 'degraded'
      this.details = `Journal append failed: ${code}`
      const wrapped: any = new Error(`EDR_RESPONSE_STORE_APPEND_FAILED:${code}`, { cause: error })
      wrapped.code = error?.code || 'EDR_RESPONSE_STORE_APPEND_FAILED'
      throw wrapped
    }
  }

  private loadJournal<T>(path: string, validate: (record: T) => boolean, errorCode: string): T[] {
    if (!existsSync(path)) return []
    const content = readFileSync(path)
    const records: T[] = []
    let offset = 0
    let validOffset = 0
    let lineNumber = 0
    while (offset < content.length) {
      const newline = content.indexOf(0x0a, offset)
      const end = newline < 0 ? content.length : newline
      const isLast = end === content.length
      const raw = content.subarray(offset, end).toString('utf8')
      try {
        const value = JSON.parse(raw) as JournalLine<T>
        const unsigned = { schemaVersion: value?.schemaVersion, record: value?.record }
        if (value?.schemaVersion !== EDR_SCHEMA_VERSION || typeof value.checksum !== 'string' ||
            this.digest(unsigned) !== value.checksum || !validate(value.record)) throw new Error('invalid record')
        records.push(value.record)
      } catch (error) {
        if (isLast) {
          truncateSync(path, validOffset)
          this.state = 'degraded'
          this.details = `Recovered invalid journal tail in ${path}`
          return records
        }
        this.state = 'degraded'
        this.details = `${errorCode} at line ${lineNumber + 1}`
        throw new Error(errorCode)
      }
      validOffset = newline < 0 ? end : newline + 1
      offset = validOffset
      lineNumber++
    }
    return records
  }

  private validateReplay(): void {
    const latest = new Map<string, EdrResponseRecord>()
    for (const record of this.transitions) {
      const current = latest.get(record.responseId)
      if (!current) {
        if (record.state !== 'requested' || record.attempts !== 0) throw new Error('EDR_RESPONSE_STORE_CORRUPT')
      } else {
        this.assertIdentity(current, record)
        if (record.attempts < current.attempts ||
            !(record.state === current.state && record.attempts === current.attempts) && !NEXT_STATES[current.state].has(record.state)) {
          throw new Error('EDR_RESPONSE_STORE_CORRUPT')
        }
      }
      latest.set(record.responseId, record)
    }
  }

  private writeSnapshot(transitions: EdrResponseRecord[], recovery: EdrRecoveryRecord[]): void {
    const unsigned = { schemaVersion: EDR_SCHEMA_VERSION, updatedAtMs: this.now(), transitions, recovery }
    const snapshot: ResponseSnapshot = { ...unsigned, checksum: this.digest(unsigned) }
    const content = `${JSON.stringify(snapshot)}\n`
    this.atomicWrite(this.snapshotBackupPath, content)
    this.atomicWrite(this.snapshotPath, content)
  }

  private loadSnapshot(): ResponseSnapshot | null {
    const existing = [this.snapshotPath, this.snapshotBackupPath].filter(existsSync)
    if (!existing.length) return null
    const valid = existing.map((path) => ({ path, snapshot: this.readSnapshot(path) }))
      .filter((item): item is { path: string; snapshot: ResponseSnapshot } => item.snapshot !== null)
      .sort((left, right) => right.snapshot.updatedAtMs - left.snapshot.updatedAtMs)
    if (!valid.length) throw new Error('EDR_RESPONSE_SNAPSHOT_CORRUPT')
    if (valid.length !== existing.length || valid[0].path !== this.snapshotPath) {
      this.state = 'degraded'
      this.details = 'Recovered response state from redundant snapshot'
    }
    return valid[0].snapshot
  }

  private readSnapshot(path: string): ResponseSnapshot | null {
    try {
      const value = JSON.parse(readFileSync(path, 'utf8')) as ResponseSnapshot
      if (value?.schemaVersion !== EDR_SCHEMA_VERSION || !Number.isFinite(value.updatedAtMs) ||
          !Array.isArray(value.transitions) || !Array.isArray(value.recovery) || typeof value.checksum !== 'string' ||
          value.transitions.some((record) => !this.validResponse(record)) || value.recovery.some((record) => !this.validRecovery(record))) return null
      const unsigned = { schemaVersion: value.schemaVersion, updatedAtMs: value.updatedAtMs, transitions: value.transitions, recovery: value.recovery }
      return this.digest(unsigned) === value.checksum ? value : null
    } catch {
      return null
    }
  }

  private atomicWrite(path: string, content: string): void {
    const temporary = `${path}.${process.pid}.${this.now()}.tmp`
    const fd = openSync(temporary, 'w')
    try {
      writeSync(fd, content, undefined, 'utf8')
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    rmSync(path, { force: true })
    renameSync(temporary, path)
  }

  private deduplicateTransitions(records: EdrResponseRecord[]): EdrResponseRecord[] {
    const seen = new Set<string>()
    return records.filter((record) => {
      const key = `${record.responseId}|${record.state}|${record.attempts}`
      if (seen.has(key)) return false
      seen.add(key)
      return true
    })
  }

  private deduplicateRecovery(records: EdrRecoveryRecord[]): EdrRecoveryRecord[] {
    const seen = new Set<string>()
    return records.filter((record) => {
      if (seen.has(record.recoveryId)) return false
      seen.add(record.recoveryId)
      return true
    })
  }

  private assertIdentity(current: EdrResponseRecord, next: EdrResponseRecord): void {
    if (current.incidentId !== next.incidentId || current.findingId !== next.findingId || current.action !== next.action ||
        current.policyGeneration !== next.policyGeneration || current.requestedAtMs !== next.requestedAtMs ||
        JSON.stringify(current.target) !== JSON.stringify(next.target)) throw new Error('EDR_RESPONSE_ID_CONFLICT')
  }

  private validResponse(record: EdrResponseRecord): boolean {
    return record?.schemaVersion === EDR_SCHEMA_VERSION && typeof record.responseId === 'string' && Boolean(record.responseId) &&
      typeof record.incidentId === 'string' && typeof record.findingId === 'string' &&
      EDR_RESPONSE_ACTIONS.includes(record.action) && EDR_RESPONSE_STATES.includes(record.state) &&
      Number.isInteger(record.policyGeneration) && record.policyGeneration > 0 &&
      Number.isFinite(record.requestedAtMs) && Number.isFinite(record.updatedAtMs) &&
      Number.isInteger(record.attempts) && record.attempts >= 0 && typeof record.errorCode === 'string' &&
      Boolean(record.target && typeof record.target === 'object') && Boolean(record.result && typeof record.result === 'object')
  }

  private validRecovery(record: EdrRecoveryRecord): boolean {
    return record?.schemaVersion === EDR_SCHEMA_VERSION && typeof record.recoveryId === 'string' && Boolean(record.recoveryId) &&
      typeof record.responseId === 'string' && typeof record.normalizedTarget === 'string' &&
      ['file', 'registry', 'scheduled_task', 'network_isolation'].includes(record.targetKind) &&
      Number.isInteger(record.policyGeneration) && record.policyGeneration > 0 && Number.isFinite(record.createdAtMs) &&
      ['pending', 'validated', 'rejected', 'restored'].includes(record.validationState)
  }

  private digest(value: unknown): string {
    return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex')
  }
}
