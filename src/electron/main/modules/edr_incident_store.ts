import { createHash } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import { EDR_SCHEMA_VERSION, type EdrBoundedValue, type EdrCapabilityState, type EdrCheckpoint, type EdrFinding, type EdrIncident, type EdrIncidentStatus, type EdrSeverity } from './edr_types'

interface IncidentStoreOptions {
  now?: () => number
  incidentWindowMs?: number
  maxIncidents?: number
  maxAgeMs?: number
  maxBytes?: number
  maxCheckpointBytes?: number
}

interface RedundantEnvelope<T> {
  schemaVersion: number
  updatedAtMs: number
  payload: T
  checksum: string
}

const SEVERITY_RANK: Record<EdrSeverity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
const DEFAULT_MAX_INCIDENT_BYTES = 64 * 1024 * 1024
const DEFAULT_MAX_CHECKPOINT_BYTES = 64 * 1024 * 1024
const STORE_TEMP_PATTERN = /^(?:incidents|checkpoint)(?:\.backup)?\.json\.(\d+)\.\d+\.tmp$/

export class EdrIncidentStore {
  private readonly now: () => number
  private readonly incidentWindowMs: number
  private readonly maxIncidents: number
  private readonly maxAgeMs: number
  private readonly maxBytes: number
  private readonly maxCheckpointBytes: number
  private readonly incidentPath: string
  private readonly incidentBackupPath: string
  private readonly checkpointPath: string
  private readonly checkpointBackupPath: string
  private incidents: EdrIncident[] = []
  private state: EdrCapabilityState = 'active'
  private details = 'Redundant incident and checkpoint store ready'
  private incidentSequence = 0

  constructor(private readonly root: string, options: IncidentStoreOptions = {}) {
    this.now = options.now || Date.now
    this.incidentWindowMs = Math.max(1_000, options.incidentWindowMs || 5 * 60_000)
    this.maxIncidents = Math.max(1, options.maxIncidents || 10_000)
    this.maxAgeMs = Math.max(1, options.maxAgeMs || 90 * 24 * 60 * 60 * 1000)
    this.maxBytes = Math.max(1, options.maxBytes || DEFAULT_MAX_INCIDENT_BYTES)
    this.maxCheckpointBytes = Math.max(1, options.maxCheckpointBytes || DEFAULT_MAX_CHECKPOINT_BYTES)
    this.incidentPath = join(root, 'incidents.json')
    this.incidentBackupPath = join(root, 'incidents.backup.json')
    this.checkpointPath = join(root, 'checkpoint.json')
    this.checkpointBackupPath = join(root, 'checkpoint.backup.json')
    mkdirSync(root, { recursive: true })
    this.reclaimStaleTemporaryFiles()
    this.incidents = this.readRedundant<EdrIncident[]>(this.incidentPath, this.incidentBackupPath, 'EDR_INCIDENT_STORE_CORRUPT') || []
    if (this.applyRetention()) this.persistIncidents()
    this.incidentSequence = this.incidents.length
  }

  recordFindings(findings: EdrFinding[]): EdrIncident[] {
    const affected: EdrIncident[] = []
    let changed = false
    for (const finding of findings) {
      if (!this.validFinding(finding)) continue
      const existingByFinding = this.incidents.find((incident) => incident.findingIds.includes(finding.id))
      if (existingByFinding) {
        affected.push(structuredClone(existingByFinding))
        continue
      }
      const correlationKey = this.correlationKey(finding)
      let incident = [...this.incidents].reverse().find((candidate) =>
        candidate.status !== 'closed' && candidate.ruleIds.includes(finding.ruleId) &&
        candidate.processKeys.includes(finding.processKey || '') &&
        candidate.evidence.correlationKey === correlationKey &&
        finding.timestampMs >= candidate.lastSeenMs && finding.timestampMs - candidate.lastSeenMs <= this.incidentWindowMs)
      if (!incident) {
        incident = {
          schemaVersion: EDR_SCHEMA_VERSION,
          id: `incident-${finding.timestampMs}-${++this.incidentSequence}`,
          severity: finding.severity,
          status: 'open',
          ruleIds: [finding.ruleId],
          findingIds: [finding.id],
          processKeys: finding.processKey ? [finding.processKey] : [],
          firstSeenMs: finding.timestampMs,
          lastSeenMs: finding.timestampMs,
          responseIds: [],
          summary: this.boundString(finding.summary, 512),
          evidence: { correlationKey, target: this.boundString(finding.target, 1024) },
        }
        this.incidents.push(incident)
      } else {
        incident.findingIds = this.boundStrings([...incident.findingIds, finding.id], 4096, 128)
        incident.ruleIds = this.boundStrings([...incident.ruleIds, finding.ruleId], 128, 128)
        if (finding.processKey) incident.processKeys = this.boundStrings([...incident.processKeys, finding.processKey], 512, 128)
        incident.lastSeenMs = Math.max(incident.lastSeenMs, finding.timestampMs)
        if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[incident.severity]) incident.severity = finding.severity
      }
      affected.push(structuredClone(incident))
      changed = true
    }
    if (changed) {
      this.applyRetention()
      this.persistIncidents()
    }
    return affected
  }

  updateStatus(id: string, status: EdrIncidentStatus): EdrIncident {
    const incident = this.incidents.find((item) => item.id === id)
    if (!incident) throw new Error('EDR_INCIDENT_NOT_FOUND')
    incident.status = status
    this.persistIncidents()
    return structuredClone(incident)
  }

  attachResponse(id: string, responseId: string): EdrIncident {
    const incident = this.incidents.find((item) => item.id === id)
    if (!incident) throw new Error('EDR_INCIDENT_NOT_FOUND')
    incident.responseIds = this.boundStrings([...incident.responseIds, responseId], 4096, 128)
    this.persistIncidents()
    return structuredClone(incident)
  }

  loadIncidents(): EdrIncident[] {
    this.incidents = this.readRedundant<EdrIncident[]>(this.incidentPath, this.incidentBackupPath, 'EDR_INCIDENT_STORE_CORRUPT') || []
    if (this.applyRetention()) this.persistIncidents()
    return structuredClone(this.incidents)
  }

  saveCheckpoint(checkpoint: EdrCheckpoint): void {
    if (!this.validCheckpoint(checkpoint)) throw new Error('EDR_CHECKPOINT_INVALID')
    let bounded: EdrCheckpoint = {
      ...structuredClone(checkpoint),
      processNodes: checkpoint.processNodes.slice(-8192),
      fileIdentities: checkpoint.fileIdentities.slice(-50_000),
    }
    while (Buffer.byteLength(JSON.stringify(bounded), 'utf8') > this.maxCheckpointBytes) {
      if (bounded.fileIdentities.length > 0) {
        bounded = { ...bounded, fileIdentities: bounded.fileIdentities.slice(Math.max(1, Math.ceil(bounded.fileIdentities.length / 4))) }
      } else if (bounded.processNodes.length > 0) {
        bounded = { ...bounded, processNodes: bounded.processNodes.slice(Math.max(1, Math.ceil(bounded.processNodes.length / 4))) }
      } else {
        throw new Error('EDR_CHECKPOINT_CAPACITY_EXCEEDED')
      }
    }
    this.writeRedundant(this.checkpointPath, this.checkpointBackupPath, bounded)
  }

  loadCheckpoint(): EdrCheckpoint | undefined {
    return this.readRedundant<EdrCheckpoint>(this.checkpointPath, this.checkpointBackupPath, 'EDR_CHECKPOINT_STORE_CORRUPT') || undefined
  }

  health(): { state: EdrCapabilityState; details: string } {
    return { state: this.state, details: this.details }
  }

  private persistIncidents(): void {
    this.writeRedundant(this.incidentPath, this.incidentBackupPath, this.incidents)
  }

  private applyRetention(): boolean {
    const originalLength = this.incidents.length
    const cutoff = this.now() - this.maxAgeMs
    this.incidents = this.incidents.filter((incident) => incident.lastSeenMs >= cutoff).slice(-this.maxIncidents)
    if (Buffer.byteLength(JSON.stringify(this.incidents), 'utf8') > this.maxBytes) {
      let lower = 0
      let upper = this.incidents.length
      while (lower < upper) {
        const middle = Math.floor((lower + upper) / 2)
        if (Buffer.byteLength(JSON.stringify(this.incidents.slice(middle)), 'utf8') <= this.maxBytes) upper = middle
        else lower = middle + 1
      }
      this.incidents = this.incidents.slice(lower)
    }
    return this.incidents.length !== originalLength
  }

  private reclaimStaleTemporaryFiles(): void {
    let reclaimedFiles = 0
    let reclaimedBytes = 0
    for (const name of readdirSync(this.root)) {
      const match = STORE_TEMP_PATTERN.exec(name)
      if (!match) continue
      const path = join(this.root, name)
      try {
        const belongsToCurrentProcess = Number(match[1]) === process.pid
        const oldEnough = this.now() - statSync(path).mtimeMs >= 5 * 60_000
        if (!belongsToCurrentProcess || oldEnough) {
          reclaimedBytes += statSync(path).size
          rmSync(path, { force: true })
          reclaimedFiles++
        }
      } catch {}
    }
    if (reclaimedFiles > 0) {
      this.details = `Reclaimed ${reclaimedFiles} stale incident snapshots (${reclaimedBytes} bytes)`
    }
  }

  private writeRedundant<T>(primary: string, backup: string, payload: T): void {
    const unsigned = { schemaVersion: EDR_SCHEMA_VERSION, updatedAtMs: this.now(), payload }
    const envelope: RedundantEnvelope<T> = { ...unsigned, checksum: this.digest(unsigned) }
    const content = `${JSON.stringify(envelope)}\n`
    this.atomicWrite(backup, content)
    this.atomicWrite(primary, content)
  }

  private readRedundant<T>(primary: string, backup: string, errorCode: string): T | null {
    const existing = [primary, backup].filter(existsSync)
    if (!existing.length) return null
    const valid = existing.map((path) => ({ path, value: this.readEnvelope<T>(path) }))
      .filter((item): item is { path: string; value: RedundantEnvelope<T> } => item.value !== null)
      .sort((left, right) => right.value.updatedAtMs - left.value.updatedAtMs)
    if (!valid.length) {
      this.state = 'degraded'
      this.details = `${errorCode}: no valid redundant copy`
      throw new Error(errorCode)
    }
    if (valid.length !== existing.length || valid[0].path !== primary) {
      this.state = 'degraded'
      this.details = `Recovered ${errorCode.replace(/_CORRUPT$/, '').toLowerCase()} from redundant copy`
    }
    return structuredClone(valid[0].value.payload)
  }

  private readEnvelope<T>(path: string): RedundantEnvelope<T> | null {
    try {
      const value = JSON.parse(readFileSync(path, 'utf8')) as RedundantEnvelope<T>
      if (value?.schemaVersion !== EDR_SCHEMA_VERSION || !Number.isFinite(value.updatedAtMs) || typeof value.checksum !== 'string') return null
      const unsigned = { schemaVersion: value.schemaVersion, updatedAtMs: value.updatedAtMs, payload: value.payload }
      return this.digest(unsigned) === value.checksum ? value : null
    } catch {
      return null
    }
  }

  private atomicWrite(path: string, content: string): void {
    const temporary = `${path}.${process.pid}.${this.now()}.tmp`
    try {
      const fd = openSync(temporary, 'w')
      try {
        writeSync(fd, content, undefined, 'utf8')
        fsyncSync(fd)
      } finally {
        closeSync(fd)
      }
      rmSync(path, { force: true })
      renameSync(temporary, path)
    } finally {
      rmSync(temporary, { force: true })
    }
  }

  private correlationKey(finding: EdrFinding): string {
    const explicit = typeof finding.evidence?.correlationKey === 'string' ? finding.evidence.correlationKey : finding.target
    return this.boundString(explicit.replace(/\//g, '\\').toLowerCase(), 1024)
  }

  private validFinding(finding: EdrFinding): boolean {
    return finding?.schemaVersion === EDR_SCHEMA_VERSION && typeof finding.id === 'string' &&
      typeof finding.ruleId === 'string' && Number.isFinite(finding.timestampMs) &&
      Object.prototype.hasOwnProperty.call(SEVERITY_RANK, finding.severity)
  }

  private validCheckpoint(checkpoint: EdrCheckpoint): boolean {
    return checkpoint?.schemaVersion === EDR_SCHEMA_VERSION && Number.isFinite(checkpoint.createdAtMs) &&
      /^\d+$/.test(checkpoint.lastEventSequence) && Number.isInteger(checkpoint.policyGeneration) &&
      Array.isArray(checkpoint.processNodes) && Array.isArray(checkpoint.fileIdentities)
  }

  private digest(value: unknown): string {
    return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex')
  }

  private boundString(value: unknown, maxLength: number): string {
    return String(value || '').slice(0, maxLength)
  }

  private boundStrings(values: string[], maxItems: number, maxLength: number): string[] {
    return Array.from(new Set(values.map((value) => this.boundString(value, maxLength)))).slice(-maxItems)
  }
}
