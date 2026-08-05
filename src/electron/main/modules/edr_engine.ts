import {
  EDR_SCHEMA_VERSION,
  type EdrCapability,
  type EdrFinding,
  type EdrProcessNode,
  type EdrProcessSnapshot,
  type EdrSeverity,
  type EdrStatus,
} from './edr_types'

export interface EdrEngineOptions {
  maxProcesses?: number
  maxFindings?: number
}

function processKey(snapshot: Pick<EdrProcessSnapshot, 'pid' | 'createTimeMs'>): string {
  return `${Math.max(0, Math.trunc(snapshot.pid))}:${Math.max(0, Math.trunc(snapshot.createTimeMs))}`
}

export class EdrEngine {
  private readonly maxProcesses: number
  private readonly maxFindings: number
  private readonly processes = new Map<string, EdrProcessNode>()
  private readonly findings: EdrFinding[] = []
  private capabilities: EdrCapability[]

  constructor(options: EdrEngineOptions = {}) {
    this.maxProcesses = Math.max(1, Math.trunc(options.maxProcesses || 8192))
    this.maxFindings = Math.max(1, Math.trunc(options.maxFindings || 5000))
    const now = Date.now()
    this.capabilities = [
      { id: 'process_snapshot', name: 'Process snapshot', state: 'active', details: 'Awaiting first snapshot', lastUpdatedMs: now },
      { id: 'file_sensor', name: 'File sensor', state: 'active', details: 'MiniFilter event adapter', lastUpdatedMs: now },
      { id: 'network_sensor', name: 'Network sensor', state: 'active', details: 'WFP event adapter', lastUpdatedMs: now },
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

  getStatus(): EdrStatus {
    const findingsBySeverity: Record<EdrSeverity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 }
    for (const finding of this.findings) findingsBySeverity[finding.severity]++
    const nodes = Array.from(this.processes.values())
    return {
      schemaVersion: EDR_SCHEMA_VERSION,
      policyGeneration: 1,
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
