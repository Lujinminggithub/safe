import { join } from 'node:path'
import { EdrEngine, createDefaultEdrPolicy } from './edr_engine'
import { EdrStore } from './edr_store'
import { EDR_SCHEMA_VERSION, type EdrFinding, type EdrObservation, type EdrObservationType, type EdrPolicy, type EdrProcessIdentity, type EdrProcessSnapshot, type EdrStatus, type EdrTransportEvent } from './edr_types'

export interface EdrRuntimeOptions {
  store?: EdrStore
  storageRoot?: string
  processProvider: () => EdrProcessSnapshot[]
  identityResolver?: (pid: number, processName: string, createTimeMs: number) => EdrProcessIdentity
  evaluateInitialSnapshot?: boolean
}

export class EdrRuntime {
  private readonly engine: EdrEngine
  private readonly store: EdrStore
  private timer: NodeJS.Timeout | null = null
  private processBaselineEstablished = false

  constructor(private readonly options: EdrRuntimeOptions) {
    const storageRoot = options.storageRoot || join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'edr')
    this.store = options.store || new EdrStore(storageRoot)
    const persistedPolicy = this.store.loadPolicy()
    this.engine = new EdrEngine({ policy: persistedPolicy || createDefaultEdrPolicy() })
    this.engine.restoreFindings(this.store.loadFindings())
    this.engine.setCapability('finding_store', 'active', 'Bounded JSONL journal ready')
    const policyWarning = this.store.getPolicyLoadWarning?.()
    this.engine.setCapability('policy_store', policyWarning ? 'degraded' : 'active', policyWarning || 'Redundant atomic policy store ready')
  }

  start(intervalMs = 1000): void {
    if (this.timer) return
    this.pollProcesses()
    this.timer = setInterval(() => this.pollProcesses(), Math.max(250, intervalMs))
    this.timer.unref?.()
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer)
    this.timer = null
  }

  pollProcesses(observedAtMs = Date.now()): EdrFinding[] {
    try {
      const snapshots = this.options.processProvider()
      const started = this.engine.reconcileProcesses(snapshots, observedAtMs)
      const emitted: EdrFinding[] = []
      const evaluateStarts = this.processBaselineEstablished || this.options.evaluateInitialSnapshot === true
      this.processBaselineEstablished = true
      for (const node of started) {
        if (!evaluateStarts) continue
        const identity = this.options.identityResolver?.(node.pid, node.processName, node.createTimeMs)
        if (identity) this.engine.enrichProcess(node.processKey, identity)
        emitted.push(...this.engine.ingest({
          schemaVersion: EDR_SCHEMA_VERSION,
          type: 'process_start',
          timestampMs: observedAtMs,
          processKey: node.processKey,
          pid: node.pid,
          processName: node.processName,
        }))
      }
      this.persist(emitted)
      return emitted
    } catch (error: any) {
      this.engine.setCapability('process_snapshot', 'degraded', `Polling sensor error; short-lived process coverage is incomplete: ${error?.message || String(error)}`, observedAtMs)
      return []
    }
  }

  ingestFileEvent(event: any): EdrFinding[] {
    const supported = new Set(['file_create', 'file_write', 'file_read', 'file_delete', 'file_rename', 'registry_change', 'content_scan'])
    if (!supported.has(event?.type)) return []
    return this.ingest({
      schemaVersion: EDR_SCHEMA_VERSION,
      type: event.type,
      timestampMs: this.eventTime(event),
      processKey: typeof event.processKey === 'string' ? event.processKey : undefined,
      pid: Number(event.processId || event.pid) || 0,
      processName: String(event.processName || 'unknown'),
      path: String(event.fileName || event.originalFileName || ''),
      target: String(event.target || ''),
      action: String(event.action || ''),
      direction: String(event.direction || ''),
      channel: String(event.channel || ''),
      details: event.details && typeof event.details === 'object' ? event.details : undefined,
    } as EdrObservation)
  }

  ingestNetEvent(event: any): EdrFinding[] {
    if (!['network_connect', 'http_request', 'sni_capture'].includes(event?.type)) return []
    const host = String(event.sniDomain || event.remoteAddress || '')
    const port = Number(event.remotePort) || 0
    return this.ingest({
      schemaVersion: EDR_SCHEMA_VERSION,
      type: 'network_connect',
      timestampMs: this.eventTime(event),
      pid: Number(event.processId || event.pid) || 0,
      processName: String(event.processName || 'unknown'),
      target: host ? `${host}${port ? `:${port}` : ''}` : String(event.url || ''),
      action: String(event.action || ''),
      details: { sourceType: event.type, url: event.url || '', protocol: event.protocol || 0, remoteAddress: event.remoteAddress || '' },
    })
  }

  ingestTransportEvent(event: EdrTransportEvent): EdrFinding[] {
    const types: Record<number, EdrObservationType> = {
      1: 'process_start',
      2: 'process_exit',
      3: 'image_load',
      4: 'handle_access',
      5: 'registry_change',
      6: 'file_write',
      7: 'network_connect',
      8: 'task_change',
      9: 'wmi_activity',
      10: 'account_change',
      11: 'response_action',
    }
    const type = types[event.type]
    if (!type) return []
    return this.ingest({
      schemaVersion: EDR_SCHEMA_VERSION,
      type,
      timestampMs: this.fileTimeToUnixMs(event.wallClockTime100ns),
      pid: event.processId,
      processName: 'unknown',
      action: String(event.outcome),
      details: {
        source: 'kernel_v2',
        sequence: event.sequence,
        priority: event.priority,
        flags: event.flags,
        parentProcessId: event.parentProcessId,
        processCreateTime100ns: event.processCreateTime100ns,
        policyGeneration: event.policyGeneration,
        bootIdHash: event.bootIdHash,
        payloadBytes: event.payload.length,
      },
    })
  }

  getStatus(): EdrStatus {
    return this.engine.getStatus()
  }

  setCapability(id: string, state: 'active' | 'degraded' | 'unsupported', details: string): void {
    this.engine.setCapability(id, state, details)
  }

  getFindings(limit = 200): EdrFinding[] {
    return this.engine.getFindings(limit)
  }

  clearFindings(): void {
    this.engine.clearFindings()
    this.store.clearFindings()
  }

  getPolicy(): EdrPolicy {
    return this.engine.getPolicy()
  }

  resolveProcessKey(pid: number, timestampMs: number): string | null {
    return this.engine.resolveProcessKey({ schemaVersion: EDR_SCHEMA_VERSION, type: 'process_start', pid, timestampMs })
  }

  setPolicy(policy: EdrPolicy): EdrPolicy {
    const current = this.engine.getPolicy()
    if (policy?.policyGeneration < current.policyGeneration) throw new Error('EDR_POLICY_ROLLBACK_REJECTED')
    const validated = new EdrEngine({ policy }).getPolicy()
    if (validated.policyGeneration === current.policyGeneration && JSON.stringify(validated) !== JSON.stringify(current)) {
      throw new Error('EDR_POLICY_GENERATION_CONFLICT')
    }
    if (validated.policyGeneration === current.policyGeneration) return current
    this.store.savePolicy(validated)
    this.engine.setPolicy(validated)
    return this.engine.getPolicy()
  }

  private ingest(observation: EdrObservation): EdrFinding[] {
    const findings: EdrFinding[] = []
    if (observation.pid && !observation.processKey && !this.engine.resolveProcessKey(observation)) {
      try {
        const started = this.engine.reconcileProcesses(this.options.processProvider(), Date.now())
        for (const node of started) {
          const identity = this.options.identityResolver?.(node.pid, node.processName, node.createTimeMs)
          if (identity && identity.available !== false && (!identity.createTimeMs || identity.createTimeMs === node.createTimeMs)) {
            this.engine.enrichProcess(node.processKey, identity)
          }
          findings.push(...this.engine.ingest({
            schemaVersion: EDR_SCHEMA_VERSION,
            type: 'process_start',
            timestampMs: Math.max(node.createTimeMs, observation.timestampMs),
            processKey: node.processKey,
            pid: node.pid,
            processName: node.processName,
          }))
        }
      } catch (error: any) {
        this.engine.setCapability('process_snapshot', 'degraded', `Event-time snapshot failed: ${error?.message || String(error)}`)
      }
    }
    findings.push(...this.engine.ingest(observation))
    this.persist(findings)
    return findings
  }

  private persist(findings: EdrFinding[]): void {
    if (!findings.length) return
    try {
      this.store.appendFindings(findings)
      this.engine.setCapability('finding_store', 'active', 'Bounded JSONL journal ready')
    } catch (error: any) {
      this.engine.setCapability('finding_store', 'degraded', error?.message || String(error))
    }
  }

  private eventTime(event: any): number {
    return Number.isFinite(event?.timestampMs) && event.timestampMs > 0 ? event.timestampMs : Date.now()
  }

  private fileTimeToUnixMs(value: string): number {
    try {
      const ticks = BigInt(value)
      const epoch = 116444736000000000n
      if (ticks <= epoch) return Date.now()
      const milliseconds = (ticks - epoch) / 10000n
      return milliseconds <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(milliseconds) : Date.now()
    } catch {
      return Date.now()
    }
  }
}
