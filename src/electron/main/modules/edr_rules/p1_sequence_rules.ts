import { win32 } from 'node:path'
import { profileNetworkTarget } from '../edr_network_profile'
import type { EdrObservation, EdrProcessNode } from '../edr_types'

export interface EdrP1SequenceMatch {
  ruleId: 'EDR-LATERAL-001' | 'EDR-EXFIL-001' | 'EDR-C2-001' | 'EDR-DISCOVERY-001'
  target: string
  evidence: Record<string, unknown>
}

interface ProcessSequence {
  lastSeenMs: number
  remoteExecutionAtMs: number
  sensitiveReads: Map<string, number>
  archiveAtMs: number
  archivePath: string
  discovery: Map<string, number>
  connections: Map<string, number[]>
  cooldowns: Map<string, number>
}

const WINDOW_MS = 30 * 60_000
const MAX_PROCESSES = 2048
const MAX_CONNECTIONS = 64
const REMOTE_PORTS = new Set([135, 139, 445, 3389, 5985, 5986])
const REMOTE_TOOLS = new Set(['psexec', 'wmic', 'winrs', 'sc', 'schtasks'])
const ARCHIVE_EXTENSIONS = new Set(['.zip', '.7z', '.rar', '.cab', '.tar', '.gz'])
const DISCOVERY_COMMANDS: Record<string, string> = {
  whoami: 'accounts', net: 'accounts', nltest: 'domain', dsquery: 'domain', quser: 'sessions',
  ipconfig: 'network', tasklist: 'processes', systeminfo: 'host',
}

export interface EdrP1SequenceContext {
  actorTreeKey?: string
  archiveExfilWindowMs?: number
  lateralMovementWindowMs?: number
  c2ObservationWindowMs?: number
}

export class EdrP1SequenceInspector {
  private readonly processes = new Map<string, ProcessSequence>()
  private readonly destinationFirstSeen = new Map<string, number>()

  inspect(observation: EdrObservation, node?: EdrProcessNode, context: EdrP1SequenceContext = {}): EdrP1SequenceMatch[] {
    if (!node?.processKey) return []
    const actorTreeKey = context.actorTreeKey || node.processKey
    const archiveWindowMs = this.window(context.archiveExfilWindowMs, 10 * 60_000, 60 * 60_000)
    const lateralWindowMs = this.window(context.lateralMovementWindowMs, 5 * 60_000, 60 * 60_000)
    const c2WindowMs = this.window(context.c2ObservationWindowMs, 30 * 60_000, 24 * 60 * 60_000)
    const state = this.state(actorTreeKey, observation.timestampMs, Math.max(archiveWindowMs, lateralWindowMs, c2WindowMs))
    this.prune(state, observation.timestampMs, Math.max(archiveWindowMs, c2WindowMs))
    const output: EdrP1SequenceMatch[] = []
    const details = observation.details || {}
    if (observation.type === 'process_start') {
      const tokens = Array.isArray(details.commandTokens) ? details.commandTokens.map((value) => String(value).toLowerCase()) : []
      const process = win32.basename(node.processName || node.imagePath).replace(/\.exe$/i, '').toLowerCase()
      if (tokens.some((value) => REMOTE_TOOLS.has(value.replace(/\.exe$/i, ''))) || REMOTE_TOOLS.has(process)) {
        state.remoteExecutionAtMs = observation.timestampMs
      }
      for (const token of tokens) {
        const family = DISCOVERY_COMMANDS[token.replace(/\.exe$/i, '')]
        if (family) state.discovery.set(family, observation.timestampMs)
      }
    }
    if (observation.type === 'file_read' || observation.type === 'content_scan') {
      const sensitive = Boolean(details.classification) || (Array.isArray(details.matches) && details.matches.length > 0)
      if (sensitive && observation.path) state.sensitiveReads.set(observation.path.toLowerCase(), observation.timestampMs)
      const path = String(observation.path || '').toLowerCase()
      const inferredFamily = /\\\.ssh\\|\\credentials?\\|\\vault/i.test(path) ? 'credentials' :
        /\\(chrome|edge|firefox)\\|login data|cookies/i.test(path) ? 'browser' :
        /\\(onedrive|dropbox|google drive)\\/i.test(path) ? 'cloud' :
        /\.(c|cc|cpp|h|cs|go|java|js|py|rs)$/i.test(path) ? 'source' :
        /\.(docx?|xlsx?|pptx?|pdf|txt)$/i.test(path) ? 'documents' : ''
      const family = String(details.discoveryFamily || inferredFamily).toLowerCase()
      if (family) state.discovery.set(family.slice(0, 64), observation.timestampMs)
    }
    if (['file_create', 'file_write'].includes(observation.type) && observation.path &&
        ARCHIVE_EXTENSIONS.has(win32.extname(observation.path).toLowerCase())) {
      state.archiveAtMs = observation.timestampMs
      state.archivePath = observation.path
    }
    if (observation.type === 'network_connect') {
      const profile = profileNetworkTarget(observation.target || '',
        String(details.remoteAddress || ''), Number(details.remotePort) || 0)
      if (profile.address) {
        const endpoint = `${profile.address}:${profile.port}`
        if (!this.destinationFirstSeen.has(endpoint)) {
          this.destinationFirstSeen.set(endpoint, observation.timestampMs)
          while (this.destinationFirstSeen.size > 8192) {
            this.destinationFirstSeen.delete(this.destinationFirstSeen.keys().next().value as string)
          }
        }
        const times = state.connections.get(endpoint) || []
        times.push(observation.timestampMs)
        state.connections.set(endpoint, times.slice(-MAX_CONNECTIONS))
        if (profile.privateNetwork && REMOTE_PORTS.has(profile.port) && state.remoteExecutionAtMs > 0 &&
            observation.timestampMs - state.remoteExecutionAtMs <= lateralWindowMs) {
          this.emitOnce('EDR-LATERAL-001', observation.timestampMs, state, output, endpoint, {
            actorTree: actorTreeKey, remoteHost: profile.address, executionChannel: profile.port,
            sequence: 'remote_execution_tool->private_remote_service',
          })
        }
        const recentSensitiveReads = Array.from(state.sensitiveReads.values())
          .filter((timestamp) => observation.timestampMs - timestamp <= archiveWindowMs).length
        if (profile.external && recentSensitiveReads >= 2 && state.archiveAtMs > 0 &&
            observation.timestampMs - state.archiveAtMs <= archiveWindowMs) {
          this.emitOnce('EDR-EXFIL-001', observation.timestampMs, state, output, endpoint, {
            sensitiveReads: recentSensitiveReads, archive: state.archivePath,
            externalFlow: endpoint, actorTree: actorTreeKey,
          })
        }
        const firstSeenMs = this.destinationFirstSeen.get(endpoint) || observation.timestampMs
        const fallback = (Number(details.protocol) === 17 && profile.port === 443) ||
          details.doh === true || details.proxyBypass === true
        const c2Times = times.filter((timestamp) => observation.timestampMs - timestamp <= c2WindowMs)
        if (profile.external && node.identity?.signatureTrusted !== true && this.periodic(c2Times)) {
          const recent = c2Times.slice(-4)
          const intervals = recent.slice(1).map((value, index) => value - recent[index])
          this.emitOnce('EDR-C2-001', observation.timestampMs, state, output, endpoint, {
            actor: actorTreeKey, destinationProfile: endpoint, periodicity: intervals.join(','),
            destinationAgeMs: observation.timestampMs - firstSeenMs,
            networkFallback: fallback ? 'quic_doh_or_proxy_bypass' : details.sourceType || 'network_connect',
            downloadedBytes: Number(details.downloadedBytes) || 0,
          })
        }
        if (profile.external && state.discovery.size >= 3) {
          this.emitOnce('EDR-DISCOVERY-001', observation.timestampMs, state, output, endpoint, {
            actorTree: actorTreeKey, targetFamilies: Array.from(state.discovery.keys()).sort().join(','),
            readRate: state.discovery.size, followOnEffect: `external_flow:${endpoint}`,
          })
        }
      }
    }
    return output
  }

  private state(processKey: string, timestampMs: number, retentionMs: number): ProcessSequence {
    let value = this.processes.get(processKey)
    if (!value) {
      value = {
        lastSeenMs: timestampMs, remoteExecutionAtMs: 0, sensitiveReads: new Map(), archiveAtMs: 0,
        archivePath: '', discovery: new Map(), connections: new Map(), cooldowns: new Map(),
      }
      this.processes.set(processKey, value)
      while (this.processes.size > MAX_PROCESSES) this.processes.delete(this.processes.keys().next().value as string)
    }
    value.lastSeenMs = timestampMs
    for (const [key, state] of this.processes) if (timestampMs - state.lastSeenMs > retentionMs) this.processes.delete(key)
    return value
  }

  private prune(state: ProcessSequence, timestampMs: number, retentionMs: number): void {
    const cutoff = timestampMs - retentionMs
    for (const [key, value] of state.sensitiveReads) if (value < cutoff) state.sensitiveReads.delete(key)
    for (const [key, value] of state.discovery) if (value < cutoff) state.discovery.delete(key)
    for (const [key, values] of state.connections) {
      const retained = values.filter((value) => value >= cutoff).slice(-MAX_CONNECTIONS)
      if (retained.length) state.connections.set(key, retained)
      else state.connections.delete(key)
    }
  }

  private window(value: number | undefined, fallback: number, maximum: number): number {
    return Number.isFinite(value) ? Math.max(10_000, Math.min(maximum, Math.trunc(value!))) : fallback
  }

  private periodic(values: number[]): boolean {
    const recent = values.slice(-4)
    if (recent.length < 4 || recent[3] - recent[0] < 60_000) return false
    const intervals = recent.slice(1).map((value, index) => value - recent[index])
    const average = intervals.reduce((sum, value) => sum + value, 0) / intervals.length
    const maximumDeviation = Math.max(...intervals.map((value) => Math.abs(value - average)))
    return average >= 10_000 && maximumDeviation / average <= 0.25
  }

  private emitOnce(
    ruleId: EdrP1SequenceMatch['ruleId'],
    timestampMs: number,
    state: ProcessSequence,
    output: EdrP1SequenceMatch[],
    target: string,
    evidence: Record<string, unknown>,
  ): void {
    const key = `${ruleId}\0${target}`
    const previous = state.cooldowns.get(key)
    if (previous !== undefined && timestampMs - previous < 5 * 60_000) return
    state.cooldowns.set(key, timestampMs)
    output.push({ ruleId, target, evidence })
  }
}
