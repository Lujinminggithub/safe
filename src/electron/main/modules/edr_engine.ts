import {
  EDR_SCHEMA_VERSION,
  type EdrCapability,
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

export interface EdrEngineOptions {
  maxProcesses?: number
  maxFindings?: number
  policy?: EdrPolicy
}

interface FileMutation {
  timestampMs: number
  path: string
}

const USER_WRITABLE_MARKERS = [
  '\\appdata\\', '\\temp\\', '\\downloads\\', '\\desktop\\',
  '\\browser\\cache\\', '\\inetcache\\', '\\content.outlook\\',
]
const SUSPICIOUS_CHILDREN = new Set([
  'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe',
  'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe',
])
const RISKY_PARENTS = new Set([
  'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'acrord32.exe',
  'chrome.exe', 'msedge.exe', 'firefox.exe', 'wechat.exe', 'weixin.exe',
  'qq.exe', 'winrar.exe', '7zfm.exe',
])

export function createDefaultEdrPolicy(): EdrPolicy {
  const rule = (
    id: string,
    name: string,
    severity: EdrRuleConfig['severity'],
    mode: EdrRuleConfig['mode'] = 'audit',
    response: EdrRuleConfig['response'] = 'alert',
  ): EdrRuleConfig => ({ id, name, severity, mode, response, enabled: true, exceptions: [] })
  return {
    schemaVersion: EDR_SCHEMA_VERSION,
    policyGeneration: 1,
    ransomwareWindowMs: 10_000,
    ransomwareDistinctFileThreshold: 20,
    incidentCooldownMs: 30_000,
    rules: [
      rule('EDR-PROC-001', 'Execution from a user-writable path', 'high'),
      rule('EDR-PROC-002', 'Risky application started a script host or LOLBin', 'high'),
      rule('EDR-DEF-001', 'Endpoint protection tampering', 'critical', 'block', 'block_operation'),
      rule('EDR-RANSOM-001', 'Destructive file mutation burst', 'critical'),
      rule('EDR-EXFIL-001', 'Sensitive file followed by external network activity', 'high'),
      rule('EDR-NET-001', 'Untrusted user-writable process opened an external connection', 'medium'),
    ],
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
  private readonly fileMutations = new Map<string, FileMutation[]>()
  private readonly sensitiveEvidence = new Map<string, { timestampMs: number; path: string }>()
  private readonly incidentCooldowns = new Map<string, number>()
  private capabilities: EdrCapability[]
  private policy: EdrPolicy
  private findingSequence = 0

  constructor(options: EdrEngineOptions = {}) {
    this.maxProcesses = Math.max(1, Math.trunc(options.maxProcesses || 8192))
    this.maxFindings = Math.max(1, Math.trunc(options.maxFindings || 5000))
    this.policy = this.normalizePolicy(options.policy || createDefaultEdrPolicy())
    const now = Date.now()
    this.capabilities = [
      { id: 'process_snapshot', name: 'Process snapshot', state: 'degraded', details: 'Awaiting first snapshot', lastUpdatedMs: now },
      { id: 'file_sensor', name: 'File sensor', state: 'degraded', details: 'Awaiting MiniFilter event source', lastUpdatedMs: now },
      { id: 'network_sensor', name: 'Network sensor', state: 'degraded', details: 'Awaiting WFP event source', lastUpdatedMs: now },
      { id: 'process_handle_sensor', name: 'Process handle sensor', state: 'unsupported', details: 'Kernel event contract not implemented', lastUpdatedMs: now },
      { id: 'image_load_sensor', name: 'Image load sensor', state: 'unsupported', details: 'Kernel event contract not implemented', lastUpdatedMs: now },
      { id: 'task_wmi_sensor', name: 'Task and WMI sensor', state: 'unsupported', details: 'Sensor not implemented', lastUpdatedMs: now },
    ]
  }

  reconcileProcesses(snapshots: EdrProcessSnapshot[], observedAtMs = Date.now()): EdrProcessNode[] {
    const valid = snapshots
      .filter((snapshot) => Number.isFinite(snapshot.pid) && snapshot.pid > 0 && Number.isFinite(snapshot.createTimeMs))
      .map((snapshot) => ({ ...snapshot, pid: Math.trunc(snapshot.pid), parentPid: Math.trunc(snapshot.parentPid || 0), createTimeMs: Math.max(0, Math.trunc(snapshot.createTimeMs)) }))
    const currentKeys = new Set(valid.map(processKey))
    const keysByPid = new Map<number, string>()
    for (const snapshot of valid) keysByPid.set(snapshot.pid, processKey(snapshot))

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
          parentProcessKey: keysByPid.get(snapshot.parentPid) || existing.parentProcessKey,
          state: 'running',
          lastSeenMs: observedAtMs,
          exitTimeMs: null,
        })
        continue
      }
      const node: EdrProcessNode = {
        ...snapshot,
        processKey: key,
        parentProcessKey: keysByPid.get(snapshot.parentPid) || null,
        state: 'running',
        firstSeenMs: observedAtMs,
        lastSeenMs: observedAtMs,
        exitTimeMs: null,
      }
      this.processes.set(key, node)
      started.push(node)
    }

    this.updateCapability('process_snapshot', 'active', `Observed ${valid.length} processes`, observedAtMs)
    this.pruneProcesses()
    return started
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

    if (observation.type === 'process_start' && node) {
      if (this.isUserWritable(node.imagePath) && node.identity?.signatureTrusted !== true) {
        this.evaluate('EDR-PROC-001', observation, node, node.imagePath, {
          imagePath: node.imagePath,
          signatureTrusted: node.identity?.signatureTrusted ?? null,
          publisher: node.identity?.publisher || '',
        }, emitted)
      }
      const parent = node.parentProcessKey ? this.processes.get(node.parentProcessKey) : undefined
      if (parent && RISKY_PARENTS.has(parent.processName.toLowerCase()) &&
          (SUSPICIOUS_CHILDREN.has(node.processName.toLowerCase()) || this.isUserWritable(node.imagePath))) {
        this.evaluate('EDR-PROC-002', observation, node, node.imagePath, {
          parentProcessKey: parent.processKey,
          parentProcessName: parent.processName,
          childProcessName: node.processName,
        }, emitted)
      }
    }

    const target = observation.target || observation.path || ''
    if (target && /personalsafer/i.test(target) &&
        ['registry_change', 'file_write', 'file_delete', 'file_rename', 'protection_change'].includes(observation.type)) {
      this.evaluate('EDR-DEF-001', observation, node, target, { operation: observation.type }, emitted)
    }

    if (node && ['file_write', 'file_delete', 'file_rename'].includes(observation.type) && observation.path) {
      const windowStart = observation.timestampMs - this.policy.ransomwareWindowMs
      const mutations = (this.fileMutations.get(node.processKey) || [])
        .filter((item) => item.timestampMs >= windowStart)
      mutations.push({ timestampMs: observation.timestampMs, path: this.normalizePath(observation.path) })
      this.fileMutations.set(node.processKey, mutations)
      const distinct = new Set(mutations.map((item) => item.path))
      const directories = new Set(Array.from(distinct).map((path) => path.slice(0, path.lastIndexOf('\\'))))
      if (distinct.size >= this.policy.ransomwareDistinctFileThreshold && directories.size >= 2) {
        this.evaluate('EDR-RANSOM-001', observation, node, observation.path, {
          distinctFiles: distinct.size,
          distinctDirectories: directories.size,
          windowMs: this.policy.ransomwareWindowMs,
        }, emitted)
      }
    }

    if (node && observation.type === 'content_scan' && observation.path &&
        (['block', 'blocked', 'quarantine', 'quarantined'].includes(String(observation.action || '').toLowerCase()) ||
          Boolean(observation.details?.classification))) {
      this.sensitiveEvidence.set(node.processKey, { timestampMs: observation.timestampMs, path: observation.path })
    }

    if (node && observation.type === 'network_connect') {
      const sensitive = this.sensitiveEvidence.get(node.processKey)
      if (sensitive && observation.timestampMs - sensitive.timestampMs <= 5 * 60_000) {
        this.evaluate('EDR-EXFIL-001', observation, node, target, {
          sensitivePath: sensitive.path,
          networkTarget: target,
          elapsedMs: observation.timestampMs - sensitive.timestampMs,
        }, emitted)
      }
      if (this.isUserWritable(node.imagePath) && node.identity?.signatureTrusted !== true) {
        this.evaluate('EDR-NET-001', observation, node, target, {
          imagePath: node.imagePath,
          networkTarget: target,
        }, emitted)
      }
    }

    return emitted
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
    }
  }

  setCapability(id: string, state: EdrCapability['state'], details: string, observedAtMs = Date.now()): void {
    this.updateCapability(id, state, details, observedAtMs)
  }

  private updateCapability(id: string, state: EdrCapability['state'], details: string, observedAtMs: number): void {
    const capability = this.capabilities.find((item) => item.id === id)
    if (capability) Object.assign(capability, { state, details, lastUpdatedMs: observedAtMs })
    else this.capabilities.push({ id, name: id, state, details, lastUpdatedMs: observedAtMs })
  }

  private resolveProcess(observation: EdrObservation): EdrProcessNode | undefined {
    if (observation.processKey) return this.processes.get(observation.processKey)
    if (!observation.pid) return undefined
    return Array.from(this.processes.values())
      .filter((node) => node.pid === observation.pid && node.state === 'running')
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
    if (!rule?.enabled || rule.mode === 'disabled' || this.isExcepted(rule, node)) return
    const dedupeTarget = ruleId === 'EDR-RANSOM-001' || ruleId === 'EDR-PROC-001' || ruleId === 'EDR-PROC-002'
      ? '' : this.normalizePath(target)
    const cooldownKey = `${ruleId}|${node?.processKey || observation.processKey || observation.pid || 0}|${dedupeTarget}`
    const previous = this.incidentCooldowns.get(cooldownKey)
    if (previous !== undefined && observation.timestampMs - previous < this.policy.incidentCooldownMs) return
    this.incidentCooldowns.set(cooldownKey, observation.timestampMs)

    const finding: EdrFinding = {
      id: `edr-${observation.timestampMs}-${++this.findingSequence}`,
      schemaVersion: EDR_SCHEMA_VERSION,
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.severity,
      mode: rule.mode,
      response: rule.mode === 'block' ? rule.response : 'alert',
      timestampMs: observation.timestampMs,
      processKey: node?.processKey || observation.processKey || null,
      pid: node?.pid || observation.pid || 0,
      processName: node?.processName || observation.processName || 'unknown',
      target,
      summary: `${rule.name}: ${target || node?.imagePath || observation.processName || 'unknown target'}`,
      evidence: { observationType: observation.type, ...evidence },
      policyGeneration: this.policy.policyGeneration,
    }
    this.findings.push(finding)
    if (this.findings.length > this.maxFindings) this.findings.splice(0, this.findings.length - this.maxFindings)
    emitted.push(finding)
  }

  private isExcepted(rule: EdrRuleConfig, node: EdrProcessNode | undefined): boolean {
    if (!node) return false
    const parent = node.parentProcessKey ? this.processes.get(node.parentProcessKey) : undefined
    return rule.exceptions.some((exception) => this.exceptionMatches(exception, node, parent))
  }

  private exceptionMatches(exception: EdrRuleException, node: EdrProcessNode, parent?: EdrProcessNode): boolean {
    const checks: boolean[] = []
    if (exception.processNames?.length) checks.push(exception.processNames.some((value) => value.toLowerCase() === node.processName.toLowerCase()))
    if (exception.imagePathPrefixes?.length) checks.push(exception.imagePathPrefixes.some((value) => this.normalizePath(node.imagePath).startsWith(this.normalizePath(value))))
    if (exception.publishers?.length) checks.push(exception.publishers.some((value) => value.toLowerCase() === (node.identity?.publisher || '').toLowerCase()))
    if (exception.sha256?.length) checks.push(exception.sha256.some((value) => value.toLowerCase() === (node.identity?.sha256 || '').toLowerCase()))
    if (exception.parentProcessNames?.length) checks.push(Boolean(parent && exception.parentProcessNames.some((value) => value.toLowerCase() === parent.processName.toLowerCase())))
    return checks.length >= 2 && checks.every(Boolean)
  }

  private normalizePolicy(policy: EdrPolicy): EdrPolicy {
    if (policy.schemaVersion !== EDR_SCHEMA_VERSION || !Number.isInteger(policy.policyGeneration) || policy.policyGeneration < 1) {
      throw new Error('EDR_POLICY_INVALID')
    }
    return {
      ...structuredClone(policy),
      ransomwareWindowMs: Math.max(1_000, Math.min(60_000, Math.trunc(policy.ransomwareWindowMs))),
      ransomwareDistinctFileThreshold: Math.max(3, Math.min(10_000, Math.trunc(policy.ransomwareDistinctFileThreshold))),
      incidentCooldownMs: Math.max(1_000, Math.min(10 * 60_000, Math.trunc(policy.incidentCooldownMs))),
      rules: policy.rules.map((rule) => ({ ...rule, exceptions: Array.isArray(rule.exceptions) ? rule.exceptions : [] })),
    }
  }

  private normalizePath(value: string): string {
    return value.replace(/\//g, '\\').replace(/\\+/g, '\\').toLowerCase()
  }

  private isUserWritable(value: string): boolean {
    const normalized = this.normalizePath(value)
    return normalized.includes('\\users\\') && USER_WRITABLE_MARKERS.some((marker) => normalized.includes(marker))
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
