import {
  EDR_SCHEMA_VERSION,
  type EdrCapability,
  type EdrCapabilityId,
  type EdrFinding,
  type EdrObservation,
  type EdrPolicy,
  type EdrProcessNode,
  type EdrProcessIdentity,
  type EdrProcessSnapshot,
  type EdrRuleConfig,
  type EdrRuleException,
  type EdrSeverity,
  type EdrStatus,
} from './edr_types'
import { isIP } from 'node:net'
import { EDR_RULE_BY_ID, EDR_RULE_CATALOG, EDR_RULE_PACK } from './edr_rule_catalog'
import { EdrRuleHealthTracker } from './edr_rule_health'
import { inspectProcessStart, isUserWritableExecutionPath, type EdrScriptCandidate } from './edr_rules/process_rules'
import { inspectCredentialObservation } from './edr_rules/credential_rules'
import { inspectPersistenceObservation } from './edr_rules/persistence_rules'
import { inspectP1HostObservation } from './edr_rules/p1_host_rules'
import { normalizeRegistryTarget } from './edr_registry_normalizer'
import { EdrRansomwareInspector } from './edr_rules/ransomware_rules'
import { EdrP1SequenceInspector } from './edr_rules/p1_sequence_rules'
import { evaluateSigmaRule, type ImportedSigmaRule } from './sigma_rule_importer'

export interface EdrEngineOptions {
  maxProcesses?: number
  maxFindings?: number
  policy?: EdrPolicy
  sigmaRules?: ImportedSigmaRule[]
  trustedProductPaths?: string[]
  trustedProductIdentities?: Array<{ path: string; sha256: string }>
  trustedSystemPathPrefixes?: string[]
  trustedProductChildExecutables?: string[]
}

interface ServiceRegistryTransaction {
  updatedAtMs: number
  imagePath?: string
  start?: number
  type?: number
  account?: string
  payloadIdentity?: Record<string, unknown>
}

const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical'])
const MODES = new Set(['disabled', 'audit', 'block'])
const RESPONSES = new Set(['observe', 'alert', 'block_operation', 'quarantine', 'isolate_network'])
const RESPONSE_ACTIONS = new Set(['suspend_process_tree', 'terminate_process_tree', 'isolate_network', 'quarantine_file', 'rollback_persistence', 'release_network'])
const CAPABILITY_ID = /^[a-z][a-z0-9_]{0,63}$/
const RULE_PACK_VERSION = /^\d+\.\d+\.\d+$/
const MAX_POLICY_LIFETIME_MS = 366 * 24 * 60 * 60 * 1000
const SERVICE_TRANSACTION_TTL_MS = 15 * 60_000
const MAX_SERVICE_TRANSACTIONS = 2048

export function createDefaultEdrPolicy(): EdrPolicy {
  const issuedAtMs = Date.now()
  const defaults = EDR_RULE_PACK.defaults
  const rules: EdrRuleConfig[] = EDR_RULE_CATALOG.map((definition) => ({
    id: definition.id,
    name: definition.name,
    version: definition.version,
    severity: definition.severity,
    mode: definition.defaultMode,
    response: definition.defaultResponse,
    blockSupported: definition.blockSupported,
    enabled: true,
    requiredCapabilities: [...definition.requiredCapabilities],
    failureMode: definition.defaultFailureMode,
    authorizedActions: [...definition.authorizedActions],
    exceptions: [],
  }))
  return {
    schemaVersion: EDR_SCHEMA_VERSION,
    policyGeneration: 1,
    rulePackVersion: EDR_RULE_PACK.rulePackVersion,
    issuedAtMs,
    expiresAtMs: issuedAtMs + defaults.policyLifetimeMs,
    ransomwareWindowMs: defaults.ransomwareWindowMs,
    ransomwareDistinctFileThreshold: defaults.ransomwareDistinctFileThreshold,
    ransomwareDistinctDirectoryThreshold: defaults.ransomwareDistinctDirectoryThreshold,
    scriptChainWindowMs: defaults.scriptChainWindowMs,
    archiveExfilWindowMs: defaults.archiveExfilWindowMs,
    lateralMovementWindowMs: defaults.lateralMovementWindowMs,
    c2ObservationWindowMs: defaults.c2ObservationWindowMs,
    incidentCooldownMs: defaults.incidentCooldownMs,
    vulnerableDriverSha256: [],
    managementEndpoints: [],
    responseAuthorizations: rules.map((item) => ({
      ruleId: item.id,
      actions: [...item.authorizedActions],
      maxProcessTreeTargets: defaults.maxProcessTreeTargets,
      deadlineMs: defaults.responseDeadlineMs,
      requireManagementBypass: item.authorizedActions.includes('isolate_network'),
    })),
    rules,
  }
}

function processKey(snapshot: Pick<EdrProcessSnapshot, 'pid' | 'createTimeMs'>): string {
  return `${Math.max(0, Math.trunc(snapshot.pid))}:${Math.max(0, Math.trunc(snapshot.createTimeMs))}`
}

export class EdrEngine {
  private readonly maxProcesses: number
  private readonly maxFindings: number
  private readonly processes = new Map<string, EdrProcessNode>()
  private readonly findings: EdrFinding[] = []
  private readonly p1SequenceInspector = new EdrP1SequenceInspector()
  private readonly scriptCandidates = new Map<string, EdrScriptCandidate>()
  private readonly serviceTransactions = new Map<string, ServiceRegistryTransaction>()
  private readonly ransomwareInspector = new EdrRansomwareInspector()
  private readonly incidentCooldowns = new Map<string, number>()
  private readonly ruleHealth = new EdrRuleHealthTracker(EDR_RULE_CATALOG)
  private readonly trustedProductPaths: ReadonlySet<string>
  private readonly trustedProductIdentities: ReadonlyMap<string, string>
  private readonly trustedSystemPathPrefixes: readonly string[]
  private readonly trustedProductChildExecutables: ReadonlySet<string>
  private sigmaRules: ImportedSigmaRule[]
  private capabilities: EdrCapability[]
  private policy: EdrPolicy
  private findingSequence = 0

  constructor(options: EdrEngineOptions = {}) {
    this.maxProcesses = Math.max(1, Math.trunc(options.maxProcesses || 8192))
    this.maxFindings = Math.max(1, Math.trunc(options.maxFindings || 5000))
    this.trustedProductPaths = new Set((options.trustedProductPaths || [])
      .filter((value) => typeof value === 'string' && value.length > 0 && value.length <= 1024)
      .map((value) => this.normalizePath(value)))
    this.trustedProductIdentities = new Map((options.trustedProductIdentities || [])
      .filter((value) => typeof value?.path === 'string' && value.path.length > 0 && value.path.length <= 1024 &&
        typeof value.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(value.sha256))
      .map((value) => [this.normalizePath(value.path), value.sha256.toLowerCase()]))
    this.trustedSystemPathPrefixes = (options.trustedSystemPathPrefixes || [])
      .filter((value) => typeof value === 'string' && value.length > 0 && value.length <= 1024)
      .map((value) => `${this.normalizePath(value).replace(/\\+$/, '')}\\`)
    this.trustedProductChildExecutables = new Set((options.trustedProductChildExecutables || [])
      .filter((value) => typeof value === 'string' && /^[a-z0-9_.-]{1,128}$/i.test(value))
      .map((value) => value.toLowerCase()))
    this.policy = this.normalizePolicy(options.policy || createDefaultEdrPolicy())
    this.sigmaRules = this.validateSigmaRules(options.sigmaRules || [])
    const now = Date.now()
    this.capabilities = [
      { id: 'process_snapshot', name: 'Process snapshot', state: 'degraded', details: 'Awaiting first snapshot', lastUpdatedMs: now },
      { id: 'file_sensor', name: 'File sensor', state: 'degraded', details: 'Awaiting MiniFilter event source', lastUpdatedMs: now },
      { id: 'network_sensor', name: 'Network sensor', state: 'degraded', details: 'Awaiting WFP event source', lastUpdatedMs: now },
      { id: 'process_handle_sensor', name: 'Process handle sensor', state: 'unsupported', details: 'Kernel event contract not implemented', lastUpdatedMs: now },
      { id: 'image_load_sensor', name: 'Image load sensor', state: 'unsupported', details: 'Kernel event contract not implemented', lastUpdatedMs: now },
      { id: 'scheduled_task_sensor', name: 'Scheduled task sensor', state: 'unsupported', details: 'Awaiting local sensor snapshot', lastUpdatedMs: now },
      { id: 'wmi_sensor', name: 'WMI subscription sensor', state: 'unsupported', details: 'Awaiting local sensor snapshot', lastUpdatedMs: now },
      { id: 'account_sensor', name: 'Account change sensor', state: 'unsupported', details: 'Awaiting local sensor snapshot', lastUpdatedMs: now },
      { id: 'amsi_sensor', name: 'AMSI metadata provider', state: 'unsupported', details: 'Local AMSI provider is not installed', lastUpdatedMs: now },
      { id: 'local_persistence_sensors', name: 'Persistence baseline sensors', state: 'unsupported', details: 'Awaiting signed local baseline', lastUpdatedMs: now },
    ]
  }

  setSigmaRules(rules: ImportedSigmaRule[]): void {
    this.sigmaRules = this.validateSigmaRules(rules)
  }

  private validateSigmaRules(rules: ImportedSigmaRule[]): ImportedSigmaRule[] {
    const sigmaIds = new Set<string>()
    return rules.slice(0, 256).map((rule) => {
      if (!rule?.id?.startsWith('SIGMA-') || sigmaIds.has(rule.id) || rule.defaultMode !== 'audit' || rule.blockSupported !== false) {
        throw new Error('SIGMA_RULE_SET_INVALID')
      }
      sigmaIds.add(rule.id)
      return structuredClone(rule)
    })
  }

  reconcileProcesses(snapshots: EdrProcessSnapshot[], observedAtMs = Date.now()): EdrProcessNode[] {
    const valid = snapshots
      .filter((snapshot) => Number.isFinite(snapshot.pid) && snapshot.pid > 0 && Number.isFinite(snapshot.createTimeMs) && snapshot.createTimeMs > 0)
      .map((snapshot) => ({ ...snapshot, pid: Math.trunc(snapshot.pid), parentPid: Math.trunc(snapshot.parentPid || 0), createTimeMs: Math.max(0, Math.trunc(snapshot.createTimeMs)) }))
    const currentKeys = new Set(valid.map(processKey))
    const snapshotsByPid = new Map(valid.map((snapshot) => [snapshot.pid, snapshot]))
    const parentKey = (snapshot: EdrProcessSnapshot, existing?: EdrProcessNode): string | null => {
      if (existing?.parentSource === 'kernel') return existing.parentProcessKey
      const parent = snapshotsByPid.get(snapshot.parentPid)
      if (parent && parent.createTimeMs <= snapshot.createTimeMs) return processKey(parent)
      const previousParent = existing?.parentProcessKey ? this.processes.get(existing.parentProcessKey) : undefined
      if (previousParent && previousParent.pid === snapshot.parentPid && previousParent.createTimeMs <= snapshot.createTimeMs) return previousParent.processKey
      return Array.from(this.processes.values())
        .filter((candidate) => candidate.pid === snapshot.parentPid && candidate.createTimeMs <= snapshot.createTimeMs)
        .sort((left, right) => right.createTimeMs - left.createTimeMs)[0]?.processKey || null
    }

    for (const node of this.processes.values()) {
      if (node.state === 'running' && !currentKeys.has(node.processKey)) {
        node.state = 'exited'
        node.exitTimeMs = observedAtMs
        node.lastSeenMs = observedAtMs
      }
    }

    const started: EdrProcessNode[] = []
    for (const snapshot of valid) {
      const key = processKey(snapshot)
      const existing = this.processes.get(key)
      if (existing) {
        Object.assign(existing, snapshot, {
          parentProcessKey: parentKey(snapshot, existing),
          parentSource: existing.parentSource || 'polling',
          state: 'running',
          lastSeenMs: observedAtMs,
          exitTimeMs: null,
        })
        continue
      }
      const node: EdrProcessNode = {
        ...snapshot,
        processKey: key,
        parentProcessKey: parentKey(snapshot),
        parentSource: 'polling',
        state: 'running',
        firstSeenMs: observedAtMs,
        lastSeenMs: observedAtMs,
        exitTimeMs: null,
      }
      this.processes.set(key, node)
      started.push(node)
    }

    this.updateCapability('process_snapshot', 'degraded', `Polling observed ${valid.length} processes; very short-lived processes may be missed`, observedAtMs)
    this.pruneProcesses()
    return started
  }

  observeProcessStart(snapshot: EdrProcessSnapshot, observedAtMs = Date.now()): EdrProcessNode {
    const normalized = {
      ...snapshot,
      pid: Math.trunc(snapshot.pid),
      parentPid: Math.trunc(snapshot.parentPid || 0),
      createTimeMs: Math.trunc(snapshot.createTimeMs),
    }
    const key = processKey(normalized)
    for (const candidate of this.processes.values()) {
      if (candidate.pid === normalized.pid && candidate.processKey !== key && candidate.state === 'running') {
        candidate.state = 'exited'
        candidate.exitTimeMs = observedAtMs
        candidate.lastSeenMs = observedAtMs
      }
    }
    const parent = Array.from(this.processes.values())
      .filter((candidate) => candidate.pid === normalized.parentPid && candidate.createTimeMs <= normalized.createTimeMs)
      .sort((left, right) => right.createTimeMs - left.createTimeMs)[0]
    const existing = this.processes.get(key)
    if (existing) {
      Object.assign(existing, normalized, {
        parentProcessKey: parent?.processKey || null,
        parentSource: 'kernel',
        state: 'running',
        lastSeenMs: observedAtMs,
        exitTimeMs: null,
      })
      return existing
    }
    const node: EdrProcessNode = {
      ...normalized,
      processKey: key,
      parentProcessKey: parent?.processKey || null,
      parentSource: 'kernel',
      state: 'running',
      firstSeenMs: observedAtMs,
      lastSeenMs: observedAtMs,
      exitTimeMs: null,
    }
    this.processes.set(key, node)
    this.updateCapability('process_snapshot', 'active', 'Kernel process lifecycle events are authoritative', observedAtMs)
    this.pruneProcesses()
    return node
  }

  observeProcessExit(pid: number, createTimeMs: number, observedAtMs = Date.now()): EdrProcessNode | undefined {
    const node = this.processes.get(`${Math.trunc(pid)}:${Math.trunc(createTimeMs)}`)
    if (!node) return undefined
    node.state = 'exited'
    node.exitTimeMs = observedAtMs
    node.lastSeenMs = observedAtMs
    return node
  }

  getProcess(key: string): EdrProcessNode | undefined {
    return this.processes.get(key)
  }

  getParent(key: string): EdrProcessNode | undefined {
    const parentKey = this.processes.get(key)?.parentProcessKey
    return parentKey ? this.processes.get(parentKey) : undefined
  }

  getProcesses(): EdrProcessNode[] {
    return Array.from(this.processes.values()).sort((left, right) => right.lastSeenMs - left.lastSeenMs)
  }

  restoreProcesses(nodes: EdrProcessNode[]): void {
    for (const node of nodes.slice(-this.maxProcesses)) {
      if (!node || node.processKey !== processKey(node) || node.pid <= 0 || node.createTimeMs <= 0 ||
          !['running', 'exited'].includes(node.state)) continue
      this.processes.set(node.processKey, structuredClone(node))
    }
  }

  getFindings(limit = this.maxFindings): EdrFinding[] {
    return this.findings.slice(-Math.max(0, limit)).reverse()
  }

  restoreFindings(findings: EdrFinding[]): void {
    const valid = findings.filter((finding) =>
      finding?.schemaVersion === EDR_SCHEMA_VERSION &&
      typeof finding.id === 'string' &&
      typeof finding.ruleId === 'string' &&
      Number.isFinite(finding.timestampMs))
    this.findings.splice(0, this.findings.length, ...valid.slice(-this.maxFindings))
  }

  clearFindings(): void {
    this.findings.splice(0, this.findings.length)
    this.incidentCooldowns.clear()
  }

  getPolicy(): EdrPolicy {
    return structuredClone(this.policy)
  }

  setPolicy(policy: EdrPolicy): void {
    const next = this.normalizePolicy(policy)
    if (next.policyGeneration < this.policy.policyGeneration) throw new Error('EDR_POLICY_ROLLBACK_REJECTED')
    this.policy = next
  }

  enrichProcess(key: string, identity: EdrProcessIdentity): EdrProcessNode | undefined {
    const node = this.processes.get(key)
    if (!node) return undefined
    node.identity = { ...(node.identity || {}), ...identity }
    return node
  }

  ingest(observation: EdrObservation): EdrFinding[] {
    if (observation.schemaVersion !== EDR_SCHEMA_VERSION || !Number.isFinite(observation.timestampMs)) return []
    const node = this.resolveProcess(observation)
    const emitted: EdrFinding[] = []
    this.pruneScriptCandidates(observation.timestampMs)

    if (observation.type === 'process_start' && node) {
      const parent = node.parentProcessKey ? this.processes.get(node.parentProcessKey) : undefined
      const inspection = inspectProcessStart(observation, node, parent)
      for (const match of inspection.matches) this.evaluate(match.ruleId, observation, node, match.target, match.evidence, emitted)
      if (inspection.scriptCandidate) this.scriptCandidates.set(node.processKey, inspection.scriptCandidate)
    }
    this.correlateScriptCandidate(observation, node, emitted)

    const targetProcessKey = typeof observation.details?.targetProcessKey === 'string'
      ? observation.details.targetProcessKey : ''
    const targetProcess = targetProcessKey ? this.processes.get(targetProcessKey) : undefined
    for (const match of inspectCredentialObservation(observation, node, targetProcess)) {
      this.evaluate(match.ruleId, observation, node, match.target, match.evidence, emitted)
    }
    const persistenceObservation = this.enrichPersistenceObservation(observation, node)
    for (const match of inspectPersistenceObservation(persistenceObservation, node)) {
      this.evaluate(match.ruleId, persistenceObservation, node, match.target, match.evidence, emitted)
    }

    const target = observation.target || observation.path || ''
    if (target && /personalsafer/i.test(target) &&
        ['registry_change', 'file_write', 'file_delete', 'file_rename', 'protection_change'].includes(observation.type)) {
      this.evaluate('EDR-DEF-001', observation, node, target, { operation: observation.type }, emitted)
    }

    for (const match of this.ransomwareInspector.inspect(observation, node, this.policy)) {
      this.evaluate(match.ruleId, observation, node, match.target, match.evidence, emitted)
    }
    for (const match of inspectP1HostObservation(observation, node)) {
      this.evaluate(match.ruleId, observation, node, match.target, match.evidence, emitted)
    }

    for (const match of this.p1SequenceInspector.inspect(observation, node, {
      actorTreeKey: node ? this.actorTreeRoot(node) : '',
      archiveExfilWindowMs: this.policy.archiveExfilWindowMs,
      lateralMovementWindowMs: this.policy.lateralMovementWindowMs,
      c2ObservationWindowMs: this.policy.c2ObservationWindowMs,
    })) {
      this.evaluate(match.ruleId, observation, node, match.target, match.evidence, emitted)
    }

    for (const rule of this.sigmaRules) {
      if (evaluateSigmaRule(rule, observation)) this.evaluateSigma(rule, observation, node, emitted)
    }

    return emitted
  }

  private evaluateSigma(
    rule: ImportedSigmaRule,
    observation: EdrObservation,
    node: EdrProcessNode | undefined,
    emitted: EdrFinding[],
  ): void {
    if (this.isTrustedProductActor(node)) return
    const target = observation.target || observation.path || node?.imagePath || observation.processName || 'unknown target'
    const cooldownKey = `${rule.id}|${node?.processKey || observation.processKey || observation.pid || 0}|${this.normalizePath(target)}`
    const previous = this.incidentCooldowns.get(cooldownKey)
    if (previous !== undefined && observation.timestampMs - previous < this.policy.incidentCooldownMs) return
    this.incidentCooldowns.set(cooldownKey, observation.timestampMs)
    const finding: EdrFinding = {
      id: `edr-${observation.timestampMs}-${++this.findingSequence}`,
      schemaVersion: EDR_SCHEMA_VERSION,
      ruleId: rule.id,
      ruleName: rule.title,
      severity: rule.severity,
      mode: 'audit',
      response: 'alert',
      timestampMs: observation.timestampMs,
      processKey: node?.processKey || observation.processKey || null,
      pid: node?.pid || observation.pid || 0,
      processName: node?.processName || observation.processName || 'unknown',
      target,
      summary: `${rule.title}: ${target}`,
      evidence: {
        observationType: observation.type,
        source: 'sigma',
        sourceId: rule.sourceId,
        author: rule.author,
        license: rule.license,
        status: rule.status,
        tags: rule.tags,
        references: rule.references,
      },
      policyGeneration: this.policy.policyGeneration,
    }
    this.findings.push(finding)
    if (this.findings.length > this.maxFindings) this.findings.splice(0, this.findings.length - this.maxFindings)
    emitted.push(finding)
  }

  private actorTreeRoot(node: EdrProcessNode): string {
    const sharedBoundaries = new Set([
      'explorer.exe', 'userinit.exe', 'winlogon.exe', 'services.exe', 'svchost.exe', 'taskhostw.exe',
      'system', 'smss.exe', 'wininit.exe',
    ])
    let current = node
    const seen = new Set<string>()
    for (let depth = 0; depth < 4 && current.parentProcessKey && !seen.has(current.processKey); ++depth) {
      seen.add(current.processKey)
      const parent = this.processes.get(current.parentProcessKey)
      if (!parent || sharedBoundaries.has(parent.processName.toLowerCase())) break
      current = parent
    }
    return current.processKey
  }

  getStatus(): EdrStatus {
    const findingsBySeverity: Record<EdrSeverity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 }
    for (const finding of this.findings) findingsBySeverity[finding.severity]++
    const nodes = Array.from(this.processes.values())
    return {
      schemaVersion: EDR_SCHEMA_VERSION,
      policyGeneration: this.policy.policyGeneration,
      processCount: nodes.length,
      runningProcessCount: nodes.filter((node) => node.state === 'running').length,
      findingCount: this.findings.length,
      findingsBySeverity,
      capabilities: this.capabilities.map((item) => ({ ...item })),
      ruleHealth: this.ruleHealth.snapshot(this.policy, this.capabilities),
    }
  }

  setCapability(id: EdrCapabilityId, state: EdrCapability['state'], details: string, observedAtMs = Date.now()): void {
    this.updateCapability(id, state, details, observedAtMs)
  }

  resolveProcessKey(observation: EdrObservation): string | null {
    return this.resolveProcess(observation)?.processKey || null
  }

  private enrichPersistenceObservation(observation: EdrObservation, actor?: EdrProcessNode): EdrObservation {
    if (observation.type !== 'registry_change') return observation
    const valueName = typeof observation.details?.registryValueName === 'string'
      ? observation.details.registryValueName : ''
    const target = normalizeRegistryTarget(
      observation.target || observation.path || '', valueName, actor?.identity?.userSid || '')
    if (target.family !== 'service_driver') return observation

    for (const [key, transaction] of this.serviceTransactions) {
      if (observation.timestampMs - transaction.updatedAtMs > SERVICE_TRANSACTION_TTL_MS) {
        this.serviceTransactions.delete(key)
      }
    }
    const existing = this.serviceTransactions.get(target.canonicalKey) || { updatedAtMs: observation.timestampMs }
    const transaction: ServiceRegistryTransaction = { ...existing, updatedAtMs: observation.timestampMs }
    const stringValue = typeof observation.details?.registryData === 'string'
      ? observation.details.registryData : ''
    const numericValue = Number(observation.details?.registryNumericData)
    if (target.canonicalValue === 'imagepath' && stringValue) transaction.imagePath = stringValue
    if (target.canonicalValue === 'objectname' && stringValue) transaction.account = stringValue
    if (target.canonicalValue === 'start' && Number.isFinite(numericValue)) transaction.start = numericValue
    if (target.canonicalValue === 'type' && Number.isFinite(numericValue)) transaction.type = numericValue
    if (observation.details?.payloadIdentity && typeof observation.details.payloadIdentity === 'object') {
      transaction.payloadIdentity = { ...(observation.details.payloadIdentity as Record<string, unknown>) }
    }
    this.serviceTransactions.delete(target.canonicalKey)
    this.serviceTransactions.set(target.canonicalKey, transaction)
    while (this.serviceTransactions.size > MAX_SERVICE_TRANSACTIONS) {
      const oldest = this.serviceTransactions.keys().next().value
      if (typeof oldest !== 'string') break
      this.serviceTransactions.delete(oldest)
    }
    return {
      ...observation,
      details: {
        ...(observation.details || {}),
        serviceSnapshot: {
          imagePath: transaction.imagePath || '',
          start: transaction.start,
          type: transaction.type,
          account: transaction.account || '',
        },
        ...(transaction.payloadIdentity ? { payloadIdentity: transaction.payloadIdentity } : {}),
      },
    }
  }

  private updateCapability(id: EdrCapabilityId, state: EdrCapability['state'], details: string, observedAtMs: number): void {
    const capability = this.capabilities.find((item) => item.id === id)
    if (capability) Object.assign(capability, { state, details, lastUpdatedMs: observedAtMs })
    else this.capabilities.push({ id, name: id, state, details, lastUpdatedMs: observedAtMs })
  }

  private resolveProcess(observation: EdrObservation): EdrProcessNode | undefined {
    if (observation.processKey) {
      const node = this.processes.get(observation.processKey)
      return node && node.createTimeMs <= observation.timestampMs &&
        (node.exitTimeMs === null || observation.timestampMs <= node.exitTimeMs) ? node : undefined
    }
    if (!observation.pid) return undefined
    return Array.from(this.processes.values())
      .filter((node) => node.pid === observation.pid &&
        node.createTimeMs <= observation.timestampMs &&
        (node.exitTimeMs === null || observation.timestampMs <= node.exitTimeMs))
      .sort((left, right) => right.createTimeMs - left.createTimeMs)[0]
  }

  private evaluate(
    ruleId: string,
    observation: EdrObservation,
    node: EdrProcessNode | undefined,
    target: string,
    evidence: Record<string, unknown>,
    emitted: EdrFinding[],
  ): void {
    const rule = this.policy.rules.find((item) => item.id === ruleId)
    if (!rule?.enabled || rule.mode === 'disabled') return
    if (this.isTrustedProductActor(node)) {
      this.ruleHealth.recordEvaluation(ruleId, {
        timestampMs: observation.timestampMs,
        matched: false,
        excepted: true,
      })
      return
    }
    const excepted = this.isExcepted(rule, node, observation, target)
    this.ruleHealth.recordEvaluation(ruleId, { timestampMs: observation.timestampMs, matched: !excepted, excepted })
    if (excepted) return
    const dedupeTarget = ruleId === 'EDR-RANSOM-001' || ruleId === 'EDR-PROC-001' || ruleId === 'EDR-PROC-002'
      ? '' : this.normalizePath(target)
    const cooldownKey = `${ruleId}|${node?.processKey || observation.processKey || observation.pid || 0}|${dedupeTarget}`
    const previous = this.incidentCooldowns.get(cooldownKey)
    if (previous !== undefined && observation.timestampMs - previous < this.policy.incidentCooldownMs) return
    this.incidentCooldowns.set(cooldownKey, observation.timestampMs)

    const operationBlocked = ['block', 'blocked', 'quarantine', 'quarantined'].includes(String(observation.action || '').toLowerCase())
    const effectiveBlock = rule.mode === 'block' && rule.blockSupported
    const finding: EdrFinding = {
      id: `edr-${observation.timestampMs}-${++this.findingSequence}`,
      schemaVersion: EDR_SCHEMA_VERSION,
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.severity,
      mode: effectiveBlock ? 'block' : 'audit',
      response: effectiveBlock ? rule.response : 'alert',
      timestampMs: observation.timestampMs,
      processKey: node?.processKey || observation.processKey || null,
      pid: node?.pid || observation.pid || 0,
      processName: node?.processName || observation.processName || 'unknown',
      target,
      summary: `${rule.name}: ${target || node?.imagePath || observation.processName || 'unknown target'}`,
      evidence: { observationType: observation.type, ruleVersion: rule.version, configuredMode: rule.mode, operationBlocked, ...evidence },
      policyGeneration: this.policy.policyGeneration,
    }
    this.findings.push(finding)
    if (this.findings.length > this.maxFindings) this.findings.splice(0, this.findings.length - this.maxFindings)
    emitted.push(finding)
  }

  private isExcepted(rule: EdrRuleConfig, node: EdrProcessNode | undefined, observation: EdrObservation, target: string): boolean {
    if (!node) return false
    const parent = node.parentProcessKey ? this.processes.get(node.parentProcessKey) : undefined
    return rule.exceptions.some((exception) => this.exceptionMatches(exception, node, parent, observation, target))
  }

  private exceptionMatches(
    exception: EdrRuleException,
    node: EdrProcessNode,
    parent: EdrProcessNode | undefined,
    observation: EdrObservation,
    target: string,
  ): boolean {
    if (exception.expiresAtMs !== undefined && observation.timestampMs > exception.expiresAtMs) return false
    const checks: boolean[] = []
    if (exception.processNames?.length) checks.push(exception.processNames.some((value) => value.toLowerCase() === node.processName.toLowerCase()))
    if (exception.imagePathPrefixes?.length) checks.push(exception.imagePathPrefixes.some((value) => this.normalizePath(node.imagePath).startsWith(this.normalizePath(value))))
    if (exception.publishers?.length) checks.push(node.identity?.signatureTrusted === true &&
      exception.publishers.some((value) => value.toLowerCase() === (node.identity?.publisher || '').toLowerCase()))
    if (exception.sha256?.length) checks.push(exception.sha256.some((value) => value.toLowerCase() === (node.identity?.sha256 || '').toLowerCase()))
    if (exception.parentProcessNames?.length) checks.push(Boolean(parent && exception.parentProcessNames.some((value) => value.toLowerCase() === parent.processName.toLowerCase())))
    if (exception.parentImagePathPrefixes?.length) checks.push(Boolean(parent && exception.parentImagePathPrefixes
      .some((value) => this.normalizePath(parent.imagePath).startsWith(this.normalizePath(value)))))
    if (exception.parentPublishers?.length) checks.push(Boolean(parent?.identity?.signatureTrusted === true &&
      exception.parentPublishers.some((value) => value.toLowerCase() === (parent.identity?.publisher || '').toLowerCase())))
    if (exception.userSids?.length) checks.push(exception.userSids.some((value) => value.toLowerCase() === (node.identity?.userSid || '').toLowerCase()))
    if (exception.sessionIds?.length) checks.push(exception.sessionIds.includes(node.identity?.sessionId ?? -1))
    if (exception.commandLinePredicates?.length) {
      const commandLine = typeof observation.details?.commandLine === 'string' ? observation.details.commandLine.toLowerCase() : ''
      checks.push(Boolean(commandLine) && exception.commandLinePredicates.every((value) => commandLine.includes(value.toLowerCase())))
    }
    if (exception.targetPrefixes?.length) checks.push(exception.targetPrefixes
      .some((value) => this.normalizePath(target).startsWith(this.normalizePath(value))))
    return checks.length >= 2 && checks.every(Boolean)
  }

  private normalizePolicy(policy: EdrPolicy): EdrPolicy {
    if (!policy || typeof policy !== 'object') throw new Error('EDR_POLICY_INVALID')
    if (Number.isFinite(policy.issuedAtMs) && Number.isFinite(policy.expiresAtMs) && policy.expiresAtMs <= policy.issuedAtMs) {
      throw new Error('EDR_POLICY_VALIDITY_INVALID')
    }
    if (Number.isFinite(policy.expiresAtMs) && policy.expiresAtMs <= Date.now()) throw new Error('EDR_POLICY_EXPIRED')
    if (policy.schemaVersion !== EDR_SCHEMA_VERSION ||
        !Number.isInteger(policy.policyGeneration) || policy.policyGeneration < 1 ||
        typeof policy.rulePackVersion !== 'string' || !RULE_PACK_VERSION.test(policy.rulePackVersion) ||
        !Number.isFinite(policy.issuedAtMs) || policy.issuedAtMs <= 0 ||
        !Number.isFinite(policy.expiresAtMs) || policy.expiresAtMs <= policy.issuedAtMs ||
        policy.expiresAtMs - policy.issuedAtMs > MAX_POLICY_LIFETIME_MS ||
        !Number.isFinite(policy.ransomwareWindowMs) || !Number.isFinite(policy.ransomwareDistinctFileThreshold) ||
        !Number.isFinite(policy.ransomwareDistinctDirectoryThreshold) || !Number.isFinite(policy.scriptChainWindowMs) ||
        !Number.isFinite(policy.archiveExfilWindowMs) || !Number.isFinite(policy.lateralMovementWindowMs) ||
        !Number.isFinite(policy.c2ObservationWindowMs) ||
        !Number.isFinite(policy.incidentCooldownMs) || !Array.isArray(policy.rules) ||
        !Array.isArray(policy.managementEndpoints) || !Array.isArray(policy.responseAuthorizations)) {
      throw new Error('EDR_POLICY_INVALID')
    }
    if (policy.rules.length !== EDR_RULE_CATALOG.length) throw new Error('EDR_POLICY_INVALID')
    const driverHashes = policy.vulnerableDriverSha256 === undefined ? [] : policy.vulnerableDriverSha256
    if (!Array.isArray(driverHashes) || driverHashes.length > 4096 ||
        driverHashes.some((item) => typeof item !== 'string' || !/^[a-f0-9]{64}$/i.test(item)) ||
        new Set(driverHashes.map((item) => item.toLowerCase())).size !== driverHashes.length) {
      throw new Error('EDR_POLICY_DRIVER_INVENTORY_INVALID')
    }
    const seen = new Set<string>()
    const rules = policy.rules.map((input) => {
      if (!input || typeof input !== 'object' || typeof input.id !== 'string' || seen.has(input.id)) throw new Error('EDR_POLICY_INVALID')
      seen.add(input.id)
      const definition = EDR_RULE_BY_ID.get(input.id)
      if (!definition || typeof input.name !== 'string' || typeof input.enabled !== 'boolean' ||
          !Number.isInteger(input.version) || input.version < 1 || input.version > 0xffff ||
          !MODES.has(input.mode) || !SEVERITIES.has(input.severity) || !RESPONSES.has(input.response) ||
          !Array.isArray(input.requiredCapabilities) || input.requiredCapabilities.length > 16 ||
          input.requiredCapabilities.some((item) => typeof item !== 'string' || !CAPABILITY_ID.test(item)) ||
          !['audit', 'fail_closed'].includes(input.failureMode) ||
          !Array.isArray(input.authorizedActions) || input.authorizedActions.length > 6 ||
          input.authorizedActions.some((item) => !RESPONSE_ACTIONS.has(item)) ||
          new Set(input.authorizedActions).size !== input.authorizedActions.length ||
          !Array.isArray(input.exceptions) || input.exceptions.length > 128) throw new Error('EDR_POLICY_INVALID')
      const requiredCapabilities = new Set(input.requiredCapabilities)
      const catalogCapabilities = new Set(definition.requiredCapabilities)
      if (input.version !== definition.version || requiredCapabilities.size !== catalogCapabilities.size ||
          [...requiredCapabilities].some((item) => !catalogCapabilities.has(item)) ||
          input.authorizedActions.some((item) => !definition.authorizedActions.includes(item)) ||
          (input.failureMode === 'fail_closed' && definition.defaultFailureMode !== 'fail_closed')) {
        throw new Error(`EDR_POLICY_RULE_INVARIANT_INVALID:${input.id}`)
      }
      if (input.mode === 'block' && !definition.blockSupported) throw new Error(`EDR_POLICY_BLOCK_UNSUPPORTED:${input.id}`)
      const exceptions = input.exceptions.map((exception) => {
        if (!exception || typeof exception.id !== 'string' || !exception.id || exception.id.length > 128 ||
            (exception.expiresAtMs !== undefined && (!Number.isFinite(exception.expiresAtMs) || exception.expiresAtMs <= policy.issuedAtMs))) {
          throw new Error('EDR_POLICY_INVALID')
        }
        let constraints = 0
        for (const field of ['processNames', 'imagePathPrefixes', 'publishers', 'sha256', 'parentProcessNames',
          'parentImagePathPrefixes', 'parentPublishers', 'userSids', 'commandLinePredicates', 'targetPrefixes'] as const) {
          const value = exception[field]
          if (value !== undefined && (!Array.isArray(value) || value.length > 64 || value.some((item) => typeof item !== 'string' || !item || item.length > 2048))) {
            throw new Error('EDR_POLICY_INVALID')
          }
          if (value?.length) constraints++
        }
        if (exception.sessionIds !== undefined && (!Array.isArray(exception.sessionIds) || exception.sessionIds.length > 64 ||
            exception.sessionIds.some((item) => !Number.isInteger(item) || item < 0 || item > 0xffffffff))) throw new Error('EDR_POLICY_INVALID')
        if (exception.sessionIds?.length) constraints++
        if (constraints < 2) throw new Error(`EDR_POLICY_EXCEPTION_TOO_BROAD:${exception.id}`)
        return structuredClone(exception)
      })
      return {
        ...structuredClone(input),
        blockSupported: definition.blockSupported,
        requiredCapabilities: [...new Set(input.requiredCapabilities)],
        authorizedActions: [...input.authorizedActions],
        exceptions,
      }
    })
    if (seen.size !== EDR_RULE_CATALOG.length || EDR_RULE_CATALOG.some((definition) => !seen.has(definition.id))) throw new Error('EDR_POLICY_INVALID')
    const managementEndpoints = this.normalizeManagementEndpoints(policy)
    const responseAuthorizations = this.normalizeResponseAuthorizations(policy, rules)
    return {
      ...structuredClone(policy),
      ransomwareWindowMs: Math.max(1_000, Math.min(60_000, Math.trunc(policy.ransomwareWindowMs))),
      ransomwareDistinctFileThreshold: Math.max(3, Math.min(10_000, Math.trunc(policy.ransomwareDistinctFileThreshold))),
      ransomwareDistinctDirectoryThreshold: Math.max(2, Math.min(1024, Math.trunc(policy.ransomwareDistinctDirectoryThreshold))),
      scriptChainWindowMs: Math.max(1_000, Math.min(10 * 60_000, Math.trunc(policy.scriptChainWindowMs))),
      archiveExfilWindowMs: Math.max(10_000, Math.min(60 * 60_000, Math.trunc(policy.archiveExfilWindowMs))),
      lateralMovementWindowMs: Math.max(10_000, Math.min(30 * 60_000, Math.trunc(policy.lateralMovementWindowMs))),
      c2ObservationWindowMs: Math.max(60_000, Math.min(24 * 60 * 60_000, Math.trunc(policy.c2ObservationWindowMs))),
      incidentCooldownMs: Math.max(1_000, Math.min(10 * 60_000, Math.trunc(policy.incidentCooldownMs))),
      vulnerableDriverSha256: driverHashes.map((item) => item.toLowerCase()),
      managementEndpoints,
      responseAuthorizations,
      rules,
    }
  }

  private normalizeManagementEndpoints(policy: EdrPolicy): EdrPolicy['managementEndpoints'] {
    if (policy.managementEndpoints.length > 64) throw new Error('EDR_POLICY_MANAGEMENT_ENDPOINT_INVALID')
    const seen = new Set<string>()
    return policy.managementEndpoints.map((endpoint) => {
      const ipVersion = typeof endpoint?.address === 'string' ? isIP(endpoint.address) : 0
      const expectedVersion = endpoint?.family === 'ipv4' ? 4 : endpoint?.family === 'ipv6' ? 6 : 0
      const maxPrefix = expectedVersion === 4 ? 32 : 128
      if (!endpoint || typeof endpoint.id !== 'string' || !endpoint.id || endpoint.id.length > 128 || seen.has(endpoint.id) ||
          !['policy_source', 'audit_sink', 'management'].includes(endpoint.purpose) || ipVersion !== expectedVersion ||
          !Number.isInteger(endpoint.prefixLength) || endpoint.prefixLength < 0 || endpoint.prefixLength > maxPrefix ||
          !['any', 'tcp', 'udp'].includes(endpoint.protocol) || !Number.isInteger(endpoint.port) || endpoint.port < 0 || endpoint.port > 65535 ||
          (endpoint.protocol !== 'any' && endpoint.port === 0) || !Number.isFinite(endpoint.expiresAtMs) ||
          endpoint.expiresAtMs <= policy.issuedAtMs || endpoint.expiresAtMs > policy.expiresAtMs) {
        throw new Error('EDR_POLICY_MANAGEMENT_ENDPOINT_INVALID')
      }
      seen.add(endpoint.id)
      return structuredClone(endpoint)
    })
  }

  private normalizeResponseAuthorizations(policy: EdrPolicy, rules: EdrRuleConfig[]): EdrPolicy['responseAuthorizations'] {
    if (policy.responseAuthorizations.length !== rules.length) throw new Error('EDR_POLICY_RESPONSE_AUTHORIZATION_INVALID')
    const rulesById = new Map(rules.map((rule) => [rule.id, rule]))
    const seen = new Set<string>()
    const result = policy.responseAuthorizations.map((authorization) => {
      const rule = rulesById.get(authorization?.ruleId)
      if (!authorization || !rule || seen.has(authorization.ruleId) || !Array.isArray(authorization.actions) ||
          authorization.actions.length > 6 || authorization.actions.some((item) => !RESPONSE_ACTIONS.has(item) || !rule.authorizedActions.includes(item)) ||
          new Set(authorization.actions).size !== authorization.actions.length ||
          !Number.isInteger(authorization.maxProcessTreeTargets) || authorization.maxProcessTreeTargets < 1 || authorization.maxProcessTreeTargets > 256 ||
          !Number.isInteger(authorization.deadlineMs) || authorization.deadlineMs < 100 || authorization.deadlineMs > 30_000 ||
          typeof authorization.requireManagementBypass !== 'boolean' ||
          (authorization.actions.includes('isolate_network') && !authorization.requireManagementBypass)) {
        throw new Error('EDR_POLICY_RESPONSE_AUTHORIZATION_INVALID')
      }
      seen.add(authorization.ruleId)
      return structuredClone(authorization)
    })
    if (seen.size !== rules.length) throw new Error('EDR_POLICY_RESPONSE_AUTHORIZATION_INVALID')
    return result
  }

  private normalizePath(value: string): string {
    return value.replace(/\//g, '\\').replace(/\\+/g, '\\').toLowerCase()
  }

  private isTrustedProductActor(node: EdrProcessNode | undefined): boolean {
    if (!node) return false
    if (this.isTrustedProductRoot(node)) return true
    const seen = new Set<string>()
    let current: EdrProcessNode | undefined = node
    for (let depth = 0; depth < 4 && current && !seen.has(current.processKey); ++depth) {
      seen.add(current.processKey)
      if (!this.isTrustedProductChild(current)) return false
      current = current.parentProcessKey ? this.processes.get(current.parentProcessKey) : undefined
      if (current && this.isTrustedProductRoot(current)) return true
    }
    return false
  }

  private isTrustedProductRoot(node: EdrProcessNode): boolean {
    const path = this.normalizePath(node.imagePath)
    const pinnedSha256 = this.trustedProductIdentities.get(path)
    if (pinnedSha256) return node.identity?.sha256?.toLowerCase() === pinnedSha256
    return node.identity?.signatureTrusted === true && this.trustedProductPaths.has(path)
  }

  private isTrustedProductChild(node: EdrProcessNode): boolean {
    const path = this.normalizePath(node.imagePath)
    const executable = path.split('\\').pop() || ''
    return node.identity?.signatureTrusted === true &&
      this.trustedProductChildExecutables.has(executable) &&
      this.trustedSystemPathPrefixes.some((prefix) => path.startsWith(prefix))
  }

  private correlateScriptCandidate(observation: EdrObservation, node: EdrProcessNode | undefined, emitted: EdrFinding[]): void {
    if (!node || !['process_start', 'image_load', 'file_create', 'file_write', 'network_connect'].includes(observation.type)) return
    const keys = [node.processKey, ...(node.parentProcessKey ? [node.parentProcessKey] : [])]
    for (const key of keys) {
      const candidate = this.scriptCandidates.get(key)
      if (!candidate || (observation.type === 'process_start' && key === node.processKey && observation.timestampMs === candidate.timestampMs)) continue
      const elapsedMs = observation.timestampMs - candidate.timestampMs
      if (elapsedMs < 0 || elapsedMs > this.policy.scriptChainWindowMs) {
        if (elapsedMs > this.policy.scriptChainWindowMs) this.scriptCandidates.delete(key)
        continue
      }
      const actor = this.processes.get(candidate.processKey)
      if (!actor) continue
      const target = observation.target || observation.path || node.imagePath
      this.evaluate('EDR-PROC-003', observation, actor, target, {
        ...candidate.evidence,
        effectType: observation.type,
        effectTarget: target,
        elapsedMs,
      }, emitted)
      this.scriptCandidates.delete(key)
      break
    }
  }

  private pruneScriptCandidates(observedAtMs: number): void {
    for (const [key, candidate] of this.scriptCandidates) {
      if (observedAtMs - candidate.timestampMs > this.policy.scriptChainWindowMs) this.scriptCandidates.delete(key)
    }
  }

  private pruneProcesses(): void {
    if (this.processes.size <= this.maxProcesses) return
    const candidates = Array.from(this.processes.values()).sort((left, right) => {
      if (left.state !== right.state) return left.state === 'exited' ? -1 : 1
      return left.lastSeenMs - right.lastSeenMs
    })
    for (const candidate of candidates) {
      if (this.processes.size <= this.maxProcesses) break
      this.processes.delete(candidate.processKey)
    }
  }
}
