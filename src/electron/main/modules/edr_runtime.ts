import { join, win32 } from 'node:path'
import { createHash } from 'node:crypto'
import { EdrEngine, createDefaultEdrPolicy } from './edr_engine'
import { EdrEventStore } from './edr_event_store'
import { EdrIncidentStore } from './edr_incident_store'
import { EdrStore } from './edr_store'
import { EDR_SCHEMA_VERSION, type EdrCapabilityId, type EdrCheckpoint, type EdrFinding, type EdrIncident, type EdrObservation, type EdrObservationType, type EdrPolicy, type EdrProcessIdentity, type EdrProcessNode, type EdrProcessSnapshot, type EdrStatus, type EdrTransportEvent, type EdrTransportRecord } from './edr_types'
import { inspectScriptCommandLine } from './edr_command_line'
import type { ImportedSigmaRule } from './sigma_rule_importer'

export interface EdrRuntimeOptions {
  store?: EdrStore
  eventStore?: EdrEventStore
  incidentStore?: EdrIncidentStore
  storageRoot?: string
  processProvider: () => EdrProcessSnapshot[]
  identityResolver?: (pid: number, processName: string, createTimeMs: number) => EdrProcessIdentity
  fileIdentityResolver?: (path: string) => object
  evaluateInitialSnapshot?: boolean
  sigmaRules?: ImportedSigmaRule[]
  trustedProductPaths?: string[]
  trustedProductIdentities?: Array<{ path: string; sha256: string }>
  trustedSystemPathPrefixes?: string[]
  trustedProductChildExecutables?: string[]
}

export class EdrRuntime {
  private readonly engine: EdrEngine
  private readonly store: EdrStore
  private readonly eventStore: EdrEventStore
  private readonly incidentStore: EdrIncidentStore
  private timer: NodeJS.Timeout | null = null
  private processBaselineEstablished = false
  private kernelProcessLifecycleActive = false
  private changesSinceCheckpoint = 0
  private lastCheckpointMs = 0
  private readonly pendingObservations: Array<{ observation: EdrObservation; eventSequence: string }> = []
  private readonly persistenceActors: Array<{ timestampMs: number; processKey: string; target: string; valueName: string }> = []

  constructor(private readonly options: EdrRuntimeOptions) {
    const storageRoot = options.storageRoot || join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'edr')
    this.store = options.store || new EdrStore(storageRoot)
    this.eventStore = options.eventStore || new EdrEventStore(join(storageRoot, 'events'))
    this.incidentStore = options.incidentStore || new EdrIncidentStore(join(storageRoot, 'incidents'))
    let persistedPolicy: EdrPolicy | undefined
    let policyFallbackWarning = ''
    try {
      persistedPolicy = this.store.loadPolicy()
    } catch (error: any) {
      if (error?.message !== 'EDR_POLICY_CORRUPT') throw error
      policyFallbackWarning = 'EDR_POLICY_CORRUPT; rejected persisted policy and retained built-in P0 protection'
    }
    this.engine = new EdrEngine({
      policy: persistedPolicy || createDefaultEdrPolicy(),
      sigmaRules: options.sigmaRules,
      trustedProductPaths: options.trustedProductPaths,
      trustedProductIdentities: options.trustedProductIdentities,
      trustedSystemPathPrefixes: options.trustedSystemPathPrefixes,
      trustedProductChildExecutables: options.trustedProductChildExecutables,
    })
    this.engine.restoreFindings(this.store.loadFindings())
    const checkpoint = this.incidentStore.loadCheckpoint()
    if (checkpoint) {
      this.engine.restoreProcesses(checkpoint.processNodes)
      this.lastCheckpointMs = checkpoint.createdAtMs
    }
    const findingWarning = this.store.getFindingLoadWarning?.()
    this.engine.setCapability('finding_store', findingWarning ? 'degraded' : 'active', findingWarning || 'Redundant bounded finding store ready')
    const policyWarning = policyFallbackWarning || this.store.getPolicyLoadWarning?.()
    this.engine.setCapability('policy_store', policyWarning ? 'degraded' : 'active', policyWarning || 'Redundant atomic policy store ready')
    this.syncEventStoreCapability()
    const incidentHealth = this.incidentStore.health()
    this.engine.setCapability('incident_store', incidentHealth.state, incidentHealth.details)
    this.engine.setCapability('event_reorder_buffer', 'active', 'Bounded cross-sensor event reorder buffer ready')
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
    this.checkpoint()
    void this.eventStore.close()
  }

  pollProcesses(observedAtMs = Date.now()): EdrFinding[] {
    try {
      const snapshots = this.options.processProvider()
      const started = this.engine.reconcileProcesses(snapshots, observedAtMs)
      if (this.kernelProcessLifecycleActive) {
        this.engine.setCapability('process_snapshot', 'active', 'Kernel lifecycle events are authoritative; polling is loss correction', observedAtMs)
      }
      const emitted: EdrFinding[] = []
      const evaluateStarts = this.processBaselineEstablished || this.options.evaluateInitialSnapshot === true
      this.processBaselineEstablished = true
      for (const node of started) {
        if (!evaluateStarts) continue
        const identity = this.options.identityResolver?.(node.pid, node.processName, node.createTimeMs)
        if (identity) this.engine.enrichProcess(node.processKey, identity)
        const observation: EdrObservation = {
          schemaVersion: EDR_SCHEMA_VERSION,
          type: 'process_start',
          timestampMs: observedAtMs,
          processKey: node.processKey,
          pid: node.pid,
          processName: node.processName,
        }
        const sequence = this.persistObservation(observation)
        const produced = this.engine.ingest(observation)
        this.attachEventSequence(produced, sequence)
        emitted.push(...produced)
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
      processKey: typeof event.processKey === 'string' ? event.processKey : undefined,
      pid: Number(event.processId || event.pid) || 0,
      processName: String(event.processName || 'unknown'),
      target: host ? `${host}${port ? `:${port}` : ''}` : String(event.url || ''),
      action: String(event.action || ''),
      details: { sourceType: event.type, url: event.url || '', protocol: event.protocol || 0,
        remoteAddress: event.remoteAddress || '', remotePort: port },
    })
  }

  ingestLocalObservation(observation: EdrObservation): EdrFinding[] {
    if (!['task_change', 'wmi_activity', 'account_change', 'script_content', 'persistence_drift'].includes(observation?.type)) return []
    return this.ingest({
      ...observation,
      schemaVersion: EDR_SCHEMA_VERSION,
      timestampMs: Number.isFinite(observation.timestampMs) ? observation.timestampMs : Date.now(),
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
    const actor = this.transportRecord(event, 'actor')
    const createTimeMs = this.fileTimeToUnixMs(event.processCreateTime100ns, 0)
    if (!actor || Number(actor.processId) !== event.processId ||
        Number(actor.parentProcessId) !== event.parentProcessId ||
        String(actor.processCreateTime100ns) !== event.processCreateTime100ns || createTimeMs <= 0) {
      this.engine.setCapability('event_transport', 'degraded', 'Rejected an EDR V2 event with inconsistent actor identity')
      return []
    }
    const timestampMs = this.fileTimeToUnixMs(event.wallClockTime100ns)
    const processKey = `${event.processId}:${createTimeMs}`
    const imagePath = String(this.transportRecord(event, 'image_path')?.value || '')
    const commandLineRecord = this.transportRecord(event, 'command_line')
    const commandLine = typeof commandLineRecord?.value === 'string' ? commandLineRecord.value : ''
    const commandTokens = commandLine ? inspectScriptCommandLine(commandLine).tokens.slice(0, 128) : []
    if (type === 'process_start') {
      this.kernelProcessLifecycleActive = true
      const node = this.engine.observeProcessStart({
        pid: event.processId,
        parentPid: event.parentProcessId,
        createTimeMs,
        imagePath,
        processName: win32.basename(imagePath) || 'unknown',
        available: true,
      }, timestampMs)
      const identity = this.options.identityResolver?.(node.pid, node.processName, node.createTimeMs)
      if (identity && identity.available !== false && (!identity.createTimeMs || identity.createTimeMs === node.createTimeMs)) {
        this.engine.enrichProcess(node.processKey, identity)
      }
      if (commandLineRecord) this.engine.setCapability('command_line_sensor', 'active', 'Validated bounded command-line record received from EDR V2 transport', timestampMs)
      const findings = this.ingest({
        schemaVersion: EDR_SCHEMA_VERSION,
        type,
        timestampMs,
        processKey: node.processKey,
        pid: node.pid,
        processName: node.processName,
        path: node.imagePath,
        details: { ...this.transportDetails(event), ...(commandLine ? { commandLine, commandTokens } : {}) },
      })
      findings.push(...this.replayPendingObservations(node))
      return findings
    }
    if (type === 'process_exit') {
      this.kernelProcessLifecycleActive = true
      const node = this.engine.observeProcessExit(event.processId, createTimeMs, timestampMs)
      if (!node) return []
      return this.ingest({
        schemaVersion: EDR_SCHEMA_VERSION,
        type,
        timestampMs,
        processKey: node.processKey,
        pid: node.pid,
        processName: node.processName,
        action: this.transportOutcome(event.outcome),
        details: this.transportDetails(event),
      })
    }

    const targetPath = String(this.transportRecord(event, 'target_path')?.value || imagePath)
    const endpoint = this.transportRecord(event, 'network_endpoint')
    const fileOperation = this.transportRecord(event, 'file_operation')
    const handleAccess = this.transportRecord(event, 'handle_access')
    const registryValueName = this.transportRecord(event, 'registry_value_name')
    const registryStringData = this.transportRecord(event, 'registry_string_data')
    const registryRecord = this.transportRecord(event, 'registry')
    const registryData = typeof registryStringData?.value === 'string' ? registryStringData.value : ''
    const registryPayloadPath = registryData ? this.registryPayloadPath(registryData) : ''
    const eventType = event.type === 6
      ? ({ 1: 'file_create', 2: 'file_write', 3: 'file_read', 4: 'file_delete', 5: 'file_rename' } as Record<number, EdrObservationType>)[Number(fileOperation?.operation)] || type
      : type
    const sensorCapability: Partial<Record<EdrObservationType, EdrCapabilityId>> = {
      image_load: 'image_load_sensor',
      handle_access: 'process_handle_sensor',
      registry_change: 'registry_sensor',
      file_create: 'file_sensor',
      file_write: 'file_sensor',
      file_read: 'file_sensor',
      file_delete: 'file_sensor',
      file_rename: 'file_sensor',
      network_connect: 'network_sensor',
      task_change: 'scheduled_task_sensor',
      wmi_activity: 'wmi_sensor',
      account_change: 'account_sensor',
    }
    const capabilityId = sensorCapability[eventType]
    if (capabilityId) this.engine.setCapability(capabilityId, 'active', `Validated ${eventType} event received from EDR V2 transport`, timestampMs)
    const remoteAddress = String(endpoint?.remoteAddress || '')
    const remotePort = Number(endpoint?.remotePort || 0)
    const targetCreateTimeMs = handleAccess
      ? this.fileTimeToUnixMs(String(handleAccess.targetCreateTime100ns || ''), 0) : 0
    const targetProcessKey = handleAccess && Number(handleAccess.targetProcessId) > 0 && targetCreateTimeMs > 0
      ? `${Number(handleAccess.targetProcessId)}:${targetCreateTimeMs}` : ''
    const targetProcess = targetProcessKey ? this.engine.getProcess(targetProcessKey) : undefined
    const resolvedImageIdentity = eventType === 'image_load' && targetPath
      ? this.options.fileIdentityResolver?.(targetPath) as Record<string, unknown> | undefined : undefined
    const imageSha256 = typeof resolvedImageIdentity?.sha256 === 'string'
      ? resolvedImageIdentity.sha256.toLowerCase() : ''
    const imageIdentity = resolvedImageIdentity ? {
      ...resolvedImageIdentity,
      vulnerable: /^[a-f0-9]{64}$/.test(imageSha256) &&
        this.engine.getPolicy().vulnerableDriverSha256.includes(imageSha256),
    } : undefined
    return this.ingest({
      schemaVersion: EDR_SCHEMA_VERSION,
      type: eventType,
      timestampMs,
      processKey,
      pid: event.processId,
      processName: 'unknown',
      path: targetPath,
      target: remoteAddress ? `${remoteAddress}${remotePort ? `:${remotePort}` : ''}`
        : targetProcess?.imagePath || targetPath,
      action: this.transportOutcome(event.outcome),
      direction: String(fileOperation?.direction ?? endpoint?.direction ?? ''),
      channel: String(fileOperation?.channel ?? ''),
      details: {
        ...this.transportDetails(event),
        ...(handleAccess ? {
          targetProcessKey,
          targetProcessName: targetProcess?.processName || '',
          targetFlags: Number(handleAccess.targetFlags || 0),
          objectType: Number(handleAccess.objectType || 0),
          requestedAccess: Number(handleAccess.requestedAccess || 0),
          grantedAccess: Number(handleAccess.grantedAccess || 0),
          removedAccess: Number(handleAccess.removedAccess || 0),
        } : {}),
        ...(registryValueName && typeof registryValueName.value === 'string'
          ? { registryValueName: registryValueName.value } : {}),
        ...(registryData ? {
          registryData,
          ...(registryPayloadPath ? {
            payloadPath: registryPayloadPath,
            payloadIdentity: this.options.fileIdentityResolver?.(registryPayloadPath) || { available: false },
          } : {}),
        } : {}),
        ...(registryRecord?.numericValuePresent === true
          ? { registryNumericData: Number(registryRecord.numericValue || 0) } : {}),
        ...(imageIdentity ? { imageIdentity } : {}),
      },
    })
  }

  getStatus(): EdrStatus {
    this.syncEventStoreCapability()
    return this.engine.getStatus()
  }

  setCapability(id: EdrCapabilityId, state: 'active' | 'degraded' | 'unsupported', details: string): void {
    this.engine.setCapability(id, state, details)
  }

  getFindings(limit = 200): EdrFinding[] {
    return this.engine.getFindings(limit)
  }

  getIncidents(limit = 200): EdrIncident[] {
    return this.incidentStore.loadIncidents().slice(-Math.max(0, limit)).reverse()
  }

  getFinding(id: string): EdrFinding | undefined {
    return this.engine.getFindings().find((item) => item.id === id)
  }

  getIncident(id: string): EdrIncident | undefined {
    return this.incidentStore.loadIncidents().find((item) => item.id === id)
  }

  attachResponse(incidentId: string, responseId: string): EdrIncident {
    return this.incidentStore.attachResponse(incidentId, responseId)
  }

  getProcessTreeTargets(processKey: string, maxTargets = 256): EdrProcessNode[] {
    const limit = Math.max(1, Math.min(256, Math.trunc(maxTargets)))
    const processes = this.engine.getProcesses()
    const byParent = new Map<string, EdrProcessNode[]>()
    for (const process of processes) {
      if (!process.parentProcessKey) continue
      const children = byParent.get(process.parentProcessKey) || []
      children.push(process)
      byParent.set(process.parentProcessKey, children)
    }
    const root = processes.find((item) => item.processKey === processKey && item.state === 'running')
    if (!root) return []
    const result: EdrProcessNode[] = []
    const queue = [root]
    const seen = new Set<string>()
    while (queue.length && result.length < limit) {
      const current = queue.shift()!
      if (seen.has(current.processKey) || current.state !== 'running') continue
      seen.add(current.processKey)
      result.push(structuredClone(current))
      queue.push(...(byParent.get(current.processKey) || []))
    }
    return result
  }

  recordResponseObservation(observation: EdrObservation): void {
    if (observation.type !== 'response_action') throw new Error('EDR_RESPONSE_OBSERVATION_INVALID')
    this.persistObservation({ ...observation, schemaVersion: EDR_SCHEMA_VERSION })
  }

  checkpoint(createdAtMs = Date.now()): EdrCheckpoint {
    const value: EdrCheckpoint = {
      schemaVersion: EDR_SCHEMA_VERSION,
      createdAtMs,
      lastEventSequence: this.eventStore.health().lastSequence,
      policyGeneration: this.engine.getPolicy().policyGeneration,
      processNodes: this.engine.getProcesses(),
      fileIdentities: [],
    }
    this.incidentStore.saveCheckpoint(value)
    this.changesSinceCheckpoint = 0
    this.lastCheckpointMs = createdAtMs
    const health = this.incidentStore.health()
    this.engine.setCapability('incident_store', health.state, health.details)
    return value
  }

  clearFindings(): void {
    this.engine.clearFindings()
    this.store.clearFindings()
  }

  getPolicy(): EdrPolicy {
    return this.engine.getPolicy()
  }

  setSigmaRules(rules: ImportedSigmaRule[]): void {
    this.engine.setSigmaRules(rules)
  }

  resolveProcessKey(pid: number, timestampMs: number): string | null {
    return this.engine.resolveProcessKey({ schemaVersion: EDR_SCHEMA_VERSION, type: 'process_start', pid, timestampMs })
  }

  resolvePersistenceActor(id: string, family: string, timestampMs: number): string | null {
    const normalizedId = String(id || '').toLowerCase()
    const identity = normalizedId.includes(':') ? normalizedId.slice(normalizedId.indexOf(':') + 1) : normalizedId
    if (!identity || identity === '__family__') return null
    const familyHints: Record<string, string[]> = {
      service: ['\\services\\'], driver: ['\\services\\'],
      autorun: ['\\currentversion\\run'], com: ['\\classes\\clsid\\'],
      office_addin: ['\\office\\', '\\addins\\'],
      browser_extension: ['\\chrome\\', '\\edge\\', '\\firefox\\', '\\extensions\\'],
      firewall_rule: ['\\firewallpolicy\\firewallrules'],
    }
    const hints = familyHints[family] || []
    const minimum = timestampMs - 120_000
    for (let index = this.persistenceActors.length - 1; index >= 0; --index) {
      const actor = this.persistenceActors[index]
      if (actor.timestampMs > timestampMs + 5_000 || actor.timestampMs < minimum) continue
      const familyMatches = family === 'office_addin'
        ? hints.every((hint) => actor.target.includes(hint))
        : hints.some((hint) => actor.target.includes(hint))
      if (hints.length && !familyMatches) continue
      const identityTokens = identity.split(':').filter((value) => value && !['hklm-run', 'hklm-runonce'].includes(value))
      if (identityTokens.some((token) => actor.target.includes(token) || actor.valueName === token)) return actor.processKey
    }
    return null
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
          const processObservation: EdrObservation = {
            schemaVersion: EDR_SCHEMA_VERSION,
            type: 'process_start',
            timestampMs: Math.max(node.createTimeMs, observation.timestampMs),
            processKey: node.processKey,
            pid: node.pid,
            processName: node.processName,
          }
          const sequence = this.persistObservation(processObservation)
          const produced = this.engine.ingest(processObservation)
          this.attachEventSequence(produced, sequence)
          findings.push(...produced)
        }
      } catch (error: any) {
        this.engine.setCapability('process_snapshot', 'degraded', `Event-time snapshot failed: ${error?.message || String(error)}`)
      }
    }
    const processBoundType = !['process_start', 'process_exit', 'response_action'].includes(observation.type)
    if (observation.pid && processBoundType && !this.engine.resolveProcessKey(observation)) {
      const sequence = this.persistObservation(observation)
      this.pendingObservations.push({ observation: structuredClone(observation), eventSequence: sequence })
      this.prunePendingObservations(observation.timestampMs)
      this.engine.setCapability('event_reorder_buffer', 'degraded',
        `Waiting for authoritative process identity for ${this.pendingObservations.length} event(s)`, observation.timestampMs)
      this.persist(findings)
      return findings
    }
    const sequence = this.persistObservation(observation)
    if (observation.type === 'registry_change') this.rememberPersistenceActor(observation)
    const produced = this.engine.ingest(observation)
    this.attachEventSequence(produced, sequence)
    findings.push(...produced)
    this.persist(findings)
    return findings
  }

  private rememberPersistenceActor(observation: EdrObservation): void {
    const processKey = observation.processKey || this.engine.resolveProcessKey(observation)
    const target = String(observation.target || observation.path || '').replace(/\//g, '\\').toLowerCase().slice(0, 2048)
    if (!processKey || !target) return
    const valueName = String(observation.details?.registryValueName || observation.details?.valueName || '').toLowerCase().slice(0, 512)
    this.persistenceActors.push({ timestampMs: observation.timestampMs, processKey, target, valueName })
    const cutoff = observation.timestampMs - 120_000
    while (this.persistenceActors.length > 2048 || (this.persistenceActors[0]?.timestampMs || 0) < cutoff) {
      this.persistenceActors.shift()
    }
  }

  private replayPendingObservations(node: EdrProcessNode): EdrFinding[] {
    const matched: Array<{ observation: EdrObservation; eventSequence: string }> = []
    const retained: Array<{ observation: EdrObservation; eventSequence: string }> = []
    for (const item of this.pendingObservations) {
      const explicitMatch = item.observation.processKey === node.processKey
      const pidMatch = !item.observation.processKey && item.observation.pid === node.pid &&
        item.observation.timestampMs >= node.createTimeMs
      if (explicitMatch || pidMatch) matched.push(item)
      else retained.push(item)
    }
    this.pendingObservations.splice(0, this.pendingObservations.length, ...retained)
    const findings: EdrFinding[] = []
    for (const item of matched.sort((left, right) => left.observation.timestampMs - right.observation.timestampMs)) {
      const produced = this.engine.ingest({ ...item.observation, processKey: node.processKey })
      this.attachEventSequence(produced, item.eventSequence)
      findings.push(...produced)
    }
    this.persist(findings)
    this.engine.setCapability('event_reorder_buffer', 'active',
      `Replayed ${matched.length} event(s); pending=${this.pendingObservations.length}`)
    return findings
  }

  private prunePendingObservations(timestampMs: number): void {
    const cutoff = timestampMs - 30_000
    const retained = this.pendingObservations
      .filter((item) => item.observation.timestampMs >= cutoff)
      .slice(-2048)
    this.pendingObservations.splice(0, this.pendingObservations.length, ...retained)
  }

  private persist(findings: EdrFinding[]): void {
    if (!findings.length) return
    try {
      this.store.appendFindings(findings)
      this.engine.setCapability('finding_store', 'active', 'Redundant bounded finding store ready')
    } catch (error: any) {
      this.engine.setCapability('finding_store', 'degraded', error?.message || String(error))
    }
    try {
      this.incidentStore.recordFindings(findings)
      const health = this.incidentStore.health()
      this.engine.setCapability('incident_store', health.state, health.details)
    } catch (error: any) {
      this.engine.setCapability('incident_store', 'degraded', error?.message || String(error))
    }
  }

  private persistObservation(observation: EdrObservation): string {
    const result = this.eventStore.enqueue(this.sanitizeObservationForStorage(observation))
    if (result.accepted) this.changesSinceCheckpoint++
    if (this.changesSinceCheckpoint >= 1000 || observation.timestampMs - this.lastCheckpointMs >= 60_000) {
      try {
        this.checkpoint(observation.timestampMs)
      } catch (error: any) {
        this.engine.setCapability('incident_store', 'degraded', `Checkpoint failed: ${error?.message || String(error)}`)
      }
    }
    this.syncEventStoreCapability()
    return result.accepted ? result.sequence : ''
  }

  private attachEventSequence(findings: EdrFinding[], sequence: string): void {
    if (!sequence) return
    for (const finding of findings) finding.evidence = { ...finding.evidence, eventSequence: sequence }
  }

  private syncEventStoreCapability(): void {
    const health = this.eventStore.health()
    this.engine.setCapability('event_store', health.state,
      `${health.details}; queued=${health.queued}; dropped=${health.dropped}; lastSequence=${health.lastSequence}`)
  }

  private eventTime(event: any): number {
    return Number.isFinite(event?.timestampMs) && event.timestampMs > 0 ? event.timestampMs : Date.now()
  }

  private transportRecord(event: EdrTransportEvent, kind: string): EdrTransportRecord | undefined {
    return Array.isArray(event.records) ? event.records.find((record) => record?.kind === kind) : undefined
  }

  private transportDetails(event: EdrTransportEvent): Record<string, unknown> {
    return {
      source: 'kernel_v2',
      sequence: event.sequence,
      priority: event.priority,
      flags: event.flags,
      parentProcessId: event.parentProcessId,
      processCreateTime100ns: event.processCreateTime100ns,
      policyGeneration: event.policyGeneration,
      bootIdHash: event.bootIdHash,
      unknownRecordCount: event.unknownRecordCount,
      records: event.records.map((record) => record.kind === 'command_line' || record.kind === 'registry_string_data'
        ? { type: record.type, flags: record.flags, kind: record.kind, redacted: true }
        : record),
    }
  }

  private sanitizeObservationForStorage(observation: EdrObservation): EdrObservation {
    const commandLine = typeof observation.details?.commandLine === 'string' ? observation.details.commandLine : ''
    const registryData = typeof observation.details?.registryData === 'string' ? observation.details.registryData : ''
    if (!commandLine && !registryData) return observation
    const details = { ...observation.details }
    if (commandLine) {
      const inspection = inspectScriptCommandLine(commandLine)
      delete details.commandLine
      delete details.commandTokens
      details.commandLineSha256 = createHash('sha256').update(commandLine, 'utf8').digest('hex')
      details.commandTokenCount = inspection.tokens.length
      details.commandExecutionSignals = inspection.executionSignals
      details.commandEffectSignals = inspection.effectSignals
    }
    if (registryData) {
      delete details.registryData
      details.registryDataSha256 = createHash('sha256').update(registryData, 'utf8').digest('hex')
      details.registryPayloadPath = this.registryPayloadPath(registryData)
    }
    return { ...observation, details }
  }

  private transportOutcome(outcome: number): string {
    return ['observed', 'allowed', 'blocked', 'failed'][outcome] || 'unknown'
  }

  private registryPayloadPath(value: string): string {
    const trimmed = value.trim()
    const quoted = /^"([^"]+)"/.exec(trimmed)?.[1]
    const candidate = quoted || /^(.*?\.(?:exe|dll|sys|scr|com))(?=\s|$)/i.exec(trimmed)?.[1] || ''
    if (!candidate) return ''
    const systemRoot = process.env.SystemRoot || 'C:\\Windows'
    return candidate.replace(/^%systemroot%/i, systemRoot).replace(/^\\systemroot/i, systemRoot)
  }

  private fileTimeToUnixMs(value: string, fallback = Date.now()): number {
    try {
      const ticks = BigInt(value)
      const epoch = 116444736000000000n
      if (ticks <= epoch) return fallback
      const milliseconds = (ticks - epoch) / 10000n
      return milliseconds <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(milliseconds) : fallback
    } catch {
      return fallback
    }
  }
}
