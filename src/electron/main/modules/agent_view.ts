import { createHash } from 'node:crypto'
import { isIP } from 'node:net'
import { win32 } from 'node:path'
import { EDR_CAPABILITY_IDS } from './edr_types'

export type AgentUserState =
  | 'protected'
  | 'protected_offline'
  | 'attention'
  | 'repair_required'
  | 'maintenance'

export interface AgentSummary {
  state: AgentUserState
  message: string
  managementConnected: boolean
  lastSyncAt: string | null
  deviceName: string
  version: string
  eventCount: number
}

export interface UserVisibleSecurityEvent {
  id: string
  timestamp: string
  severity: 'info' | 'warning' | 'high' | 'critical'
  title: string
  application: string
  target: string
  outcome: 'observed' | 'blocked' | 'contained' | 'failed'
}

export interface AgentSummaryInput {
  serviceRunning: boolean
  driverHealthy: boolean
  protectionReadable: boolean
  protectionEnabled: boolean
  maintenanceActive: boolean
  managementError: boolean
  healthReadFailed: boolean
  edrRuntimeAvailable: boolean
  capabilityStates: Array<'active' | 'degraded' | 'unsupported'>
  ruleHealthStates: Array<'active' | 'degraded' | 'unsupported' | 'disabled'>
  highRiskFindingCount: number
  managementConfigured: boolean
  managementConnected: boolean
  lastSyncAt: string | null
  deviceName: string
  version: string
  eventCount: number
}

const STATE_MESSAGES: Record<AgentUserState, string> = {
  protected: 'This device is protected.',
  protected_offline: 'Protection is active while management is offline.',
  attention: 'A security event needs your attention.',
  repair_required: 'Protection needs repair.',
  maintenance: 'Protection is in maintenance mode.',
}

function cleanDisplayText(value: unknown, fallback: string, maxLength: number): string {
  if (typeof value !== 'string') return fallback
  const cleaned = value.replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ').replace(/\s+/g, ' ').trim()
  if (!cleaned) return fallback
  return cleaned.slice(0, maxLength)
}

function ownDataValue(value: unknown, key: string): unknown {
  if (typeof value !== 'object' || value === null) return undefined
  try {
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    return descriptor && 'value' in descriptor ? descriptor.value : undefined
  } catch {
    return undefined
  }
}

const INTERNAL_MARKER = /rule\s*id|evidence|att&ck|\bt\d{4}(?:\.\d{3})?\b|policy\s*generation|policygeneration|capabilit(?:y|ies)|\bedr-[a-z0-9]+-\d{3}\b/iu
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f-\u009f]/u
const APPLICATION_NAME = /^[\p{L}\p{N} ._()+-]+$/u
const GENERAL_TARGET = /^[\p{L}\p{N} ._()+-]+$/u
const INTERNAL_CAPABILITY_IDS: ReadonlySet<string> = new Set(EDR_CAPABILITY_IDS)

function containsInternalIdentifier(value: string): boolean {
  if (INTERNAL_MARKER.test(value)) return true
  return value.toLowerCase().split(/[^a-z0-9_]+/u).some((token) => INTERNAL_CAPABILITY_IDS.has(token))
}

function containsJsonStructure(value: string): boolean {
  for (let start = 0; start < value.length; start += 1) {
    const opener = value[start]
    if (opener !== '{' && opener !== '[') continue
    const stack: string[] = []
    let quoted = false
    let escaped = false
    for (let index = start; index < value.length; index += 1) {
      const character = value[index]
      if (quoted) {
        if (escaped) escaped = false
        else if (character === '\\') escaped = true
        else if (character === '"') quoted = false
        continue
      }
      if (character === '"') {
        quoted = true
        continue
      }
      if (character === '{' || character === '[') stack.push(character)
      else if (character === '}' || character === ']') {
        const expected = character === '}' ? '{' : '['
        if (stack.pop() !== expected) break
        if (stack.length !== 0) continue
        try {
          const parsed: unknown = JSON.parse(value.slice(start, index + 1))
          if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) return true
          if (Array.isArray(parsed) && (parsed.length > 1 || parsed.some((item) => typeof item !== 'number'))) {
            return true
          }
        } catch {}
        break
      }
    }
  }
  return false
}

function formatApplication(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 1024 ||
      CONTROL_CHARACTER.test(value) || containsInternalIdentifier(value) || containsJsonStructure(value) ||
      /^[\[{]/u.test(value.trim()) ||
      /[{}\[\]="';]/u.test(value)) return 'Unknown application'
  const basename = win32.basename(value.replaceAll('/', '\\')).trim()
  if (!basename || basename.length > 128 || !APPLICATION_NAME.test(basename)) return 'Unknown application'
  return basename
}

function validPort(value: string): boolean {
  if (!/^\d{1,5}$/u.test(value)) return false
  const port = Number(value)
  return port >= 1 && port <= 65535
}

function isNetworkTarget(value: string): boolean {
  if (isIP(value) !== 0) return true
  const bracketedIpv6 = /^\[([^\]]+)\](?::(\d{1,5}))?$/u.exec(value)
  if (bracketedIpv6) return isIP(bracketedIpv6[1]) === 6 &&
    (bracketedIpv6[2] === undefined || validPort(bracketedIpv6[2]))
  const hostPort = /^([^:]+)(?::(\d{1,5}))?$/u.exec(value)
  if (!hostPort || (hostPort[2] !== undefined && !validPort(hostPort[2]))) return false
  const host = hostPort[1]
  if (isIP(host) === 4) return true
  if (host.length > 253 || !host.includes('.')) return false
  return host.split('.').every((label) => /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u.test(label))
}

const ACTIVITY_TARGETS: Readonly<Record<string, string>> = {
  process_start: '进程启动行为',
  process_exit: '进程退出行为',
  image_load: '程序模块加载',
  handle_access: '受保护进程访问',
  file_create: '文件创建操作',
  file_write: '文件写入操作',
  file_delete: '文件删除操作',
  file_rename: '文件重命名操作',
  registry_change: '系统配置修改',
  network_connect: '网络连接',
  dns_query: '域名访问',
  scheduled_task_change: '计划任务修改',
  wmi_subscription_change: 'WMI 永久订阅修改',
  service_change: '系统服务修改',
  account_change: '系统账户修改',
  protection_change: '安全防护设置修改',
}

function activityTarget(finding: unknown): string {
  const evidence = ownDataValue(finding, 'evidence')
  const observationType = ownDataValue(evidence, 'observationType')
  return typeof observationType === 'string' ? ACTIVITY_TARGETS[observationType] || '设备安全操作' : 'This device'
}

function formatTarget(value: unknown, fallback = 'This device'): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096 ||
      CONTROL_CHARACTER.test(value)) return fallback
  const trimmed = value.trim()
  if (!trimmed || containsInternalIdentifier(trimmed) || containsJsonStructure(trimmed) || /^[\[{]/u.test(trimmed) ||
      /\b[\p{L}_][\p{L}\p{N}_-]{1,32}\s*=/iu.test(trimmed)) return fallback
  if (/^[a-z]:[\\/]/iu.test(trimmed) || /^\\\\[^\\/]+[\\/][^\\/]+/u.test(trimmed)) {
    const normalized = win32.normalize(trimmed.replaceAll('/', '\\'))
    return normalized.length <= 1024 ? normalized : fallback
  }
  if (isNetworkTarget(trimmed)) return trimmed
  if (trimmed.length <= 128 && GENERAL_TARGET.test(trimmed)) return trimmed
  return fallback
}

function eventSeverity(severity: unknown): UserVisibleSecurityEvent['severity'] {
  if (severity === 'critical' || severity === 'high' || severity === 'info') return severity
  if (severity === 'low' || severity === 'medium') return 'warning'
  return 'info'
}

function eventTitle(severity: UserVisibleSecurityEvent['severity']): string {
  switch (severity) {
    case 'critical': return 'Critical security activity detected'
    case 'high': return 'High-risk security activity detected'
    case 'warning': return 'Suspicious activity detected'
    default: return 'Security activity observed'
  }
}

function eventOutcome(finding: unknown): UserVisibleSecurityEvent['outcome'] {
  const evidence = ownDataValue(finding, 'evidence')
  const responseState = ownDataValue(evidence, 'responseState')
  const responseAction = ownDataValue(evidence, 'responseAction')
  if (responseState === 'failed') return 'failed'
  if (responseState === 'succeeded' &&
      (responseAction === 'quarantine_file' || responseAction === 'isolate_network')) return 'contained'
  if (responseState === 'succeeded' || ownDataValue(evidence, 'operationBlocked') === true) return 'blocked'
  return 'observed'
}

export function mapFindingToUserEvent(finding: unknown): UserVisibleSecurityEvent | null {
  if (typeof finding !== 'object' || finding === null || Array.isArray(finding)) return null
  const rawSeverity = ownDataValue(finding, 'severity')
  const rawTimestamp = ownDataValue(finding, 'timestampMs')
  const rawId = ownDataValue(finding, 'id')
  const severity = eventSeverity(rawSeverity)
  const timestampMs = typeof rawTimestamp === 'number' && Number.isFinite(rawTimestamp) && rawTimestamp >= 0 &&
    rawTimestamp <= 8_640_000_000_000_000
    ? rawTimestamp
    : 0
  return {
    id: `event-${createHash('sha256').update(typeof rawId === 'string' ? rawId : '', 'utf8').digest('hex').slice(0, 24)}`,
    timestamp: new Date(timestampMs).toISOString(),
    severity,
    title: eventTitle(severity),
    application: formatApplication(ownDataValue(finding, 'processName')),
    target: formatTarget(ownDataValue(finding, 'target'), activityTarget(finding)),
    outcome: eventOutcome(finding),
  }
}

export function evaluateAgentUserState(input: AgentSummaryInput): AgentUserState {
  if (input.maintenanceActive) return 'maintenance'
  if (input.healthReadFailed || !input.serviceRunning || !input.driverHealthy || !input.protectionReadable ||
      !input.protectionEnabled || !input.edrRuntimeAvailable) return 'repair_required'
  if (input.managementError || input.highRiskFindingCount > 0 ||
      input.capabilityStates.includes('degraded') || input.ruleHealthStates.includes('degraded') ||
      input.ruleHealthStates.includes('unsupported')) {
    return 'attention'
  }
  if (input.managementConfigured && !input.managementConnected) return 'protected_offline'
  return 'protected'
}

export function createAgentSummary(input: AgentSummaryInput): AgentSummary {
  const state = evaluateAgentUserState(input)
  const lastSyncAt = typeof input.lastSyncAt === 'string' && Number.isFinite(Date.parse(input.lastSyncAt))
    ? new Date(input.lastSyncAt).toISOString()
    : null
  return {
    state,
    message: STATE_MESSAGES[state],
    managementConnected: input.managementConnected === true,
    lastSyncAt,
    deviceName: cleanDisplayText(input.deviceName, 'This device', 255),
    version: cleanDisplayText(input.version, 'Unknown', 64),
    eventCount: Number.isSafeInteger(input.eventCount) && input.eventCount >= 0 ? input.eventCount : 0,
  }
}

function isPlainParams(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  try {
    const prototype = Object.getPrototypeOf(value)
    return prototype === Object.prototype || prototype === null
  } catch {
    return false
  }
}

function parameterKeys(value: Record<string, unknown>, errorCode: string): string[] {
  try {
    return Object.keys(value)
  } catch {
    throw new Error(errorCode)
  }
}

export function parseAgentEventsLimit(params: unknown): number {
  if (params === undefined) return 50
  if (!isPlainParams(params)) throw new Error('AGENT_EVENTS_PARAMS_INVALID')
  const keys = parameterKeys(params, 'AGENT_EVENTS_PARAMS_INVALID')
  if (keys.length === 0) return 50
  if (keys.length !== 1 || keys[0] !== 'limit') throw new Error('AGENT_EVENTS_PARAMS_INVALID')
  const descriptor = Object.getOwnPropertyDescriptor(params, 'limit')
  if (!descriptor || !('value' in descriptor)) throw new Error('AGENT_EVENTS_PARAMS_INVALID')
  const limit = descriptor.value
  if (!Number.isInteger(limit) || (limit as number) < 1 || (limit as number) > 200) {
    throw new Error('AGENT_EVENTS_PARAMS_INVALID')
  }
  return limit as number
}

export function assertAgentSummaryParams(params: unknown): void {
  if (params === undefined) return
  if (!isPlainParams(params) || parameterKeys(params, 'AGENT_SUMMARY_PARAMS_INVALID').length !== 0) {
    throw new Error('AGENT_SUMMARY_PARAMS_INVALID')
  }
}

export interface AgentHandlerDependencies {
  readAddonLoaded: () => unknown
  readConnection: () => unknown
  readProtection: () => unknown
  readPolicySourceStatus: () => unknown
  readEdrStatus: () => unknown
  readFindings: (limit: number) => unknown
  readDeviceName: () => unknown
  readVersion: () => unknown
}

export interface AgentHandlers {
  summary: (params: unknown) => AgentSummary
  events: (params: unknown) => UserVisibleSecurityEvent[]
}

function dataField(record: unknown, key: string): { valid: boolean; value: unknown } {
  if (typeof record !== 'object' || record === null || Array.isArray(record)) return { valid: false, value: undefined }
  try {
    const descriptor = Object.getOwnPropertyDescriptor(record, key)
    if (!descriptor || !('value' in descriptor)) return { valid: false, value: undefined }
    return { valid: true, value: descriptor.value }
  } catch {
    return { valid: false, value: undefined }
  }
}

function boundedCount(value: unknown): number | null {
  return Number.isSafeInteger(value) && (value as number) >= 0 ? value as number : null
}

export function createAgentHandlers(dependencies: AgentHandlerDependencies): AgentHandlers {
  return {
    summary(params: unknown): AgentSummary {
      assertAgentSummaryParams(params)
      let healthReadFailed = false
      const capture = (reader: () => unknown): unknown => {
        try {
          return reader()
        } catch {
          healthReadFailed = true
          return undefined
        }
      }
      const field = (record: unknown, key: string): unknown => {
        const result = dataField(record, key)
        if (!result.valid) healthReadFailed = true
        return result.value
      }

      const addonLoaded = capture(dependencies.readAddonLoaded)
      if (typeof addonLoaded !== 'boolean') healthReadFailed = true
      const connection = capture(dependencies.readConnection)
      const connected = field(connection, 'connected')
      const canControl = field(connection, 'canControl')
      if (typeof connected !== 'boolean' || typeof canControl !== 'boolean') healthReadFailed = true

      const protection = capture(dependencies.readProtection)
      const protectionEnabled = field(protection, 'enabled')
      const protectionLocked = field(protection, 'locked')
      const protectionReadable = typeof protectionEnabled === 'boolean' && typeof protectionLocked === 'boolean'
      if (!protectionReadable) healthReadFailed = true

      const source = capture(dependencies.readPolicySourceStatus)
      const sourceEnabled = field(source, 'enabled')
      const sourceRunning = field(source, 'running')
      const lastSuccessAt = field(source, 'lastSuccessAt')
      const lastError = field(source, 'lastError')
      if (typeof sourceEnabled !== 'boolean' || typeof sourceRunning !== 'boolean' ||
          !(typeof lastSuccessAt === 'string' || lastSuccessAt === null) ||
          !(typeof lastError === 'string' || lastError === null)) healthReadFailed = true

      const edrStatus = capture(dependencies.readEdrStatus)
      const findingCountValue = field(edrStatus, 'findingCount')
      const findingCount = boundedCount(findingCountValue)
      const severityCounts = field(edrStatus, 'findingsBySeverity')
      const criticalCount = boundedCount(field(severityCounts, 'critical'))
      const highCount = boundedCount(field(severityCounts, 'high'))
      if (findingCount === null || criticalCount === null || highCount === null) healthReadFailed = true

      const readStates = <T extends string>(value: unknown, allowed: readonly T[]): T[] => {
        try {
          if (!Array.isArray(value)) {
            healthReadFailed = true
            return []
          }
          const states: T[] = []
          for (const item of value) {
            const state = field(item, 'state')
            if (typeof state !== 'string' || !allowed.includes(state as T)) {
              healthReadFailed = true
              continue
            }
            states.push(state as T)
          }
          return states
        } catch {
          healthReadFailed = true
          return []
        }
      }
      const capabilityStates = readStates(field(edrStatus, 'capabilities'),
        ['active', 'degraded', 'unsupported'] as const)
      const ruleHealthStates = readStates(field(edrStatus, 'ruleHealth'),
        ['active', 'degraded', 'unsupported', 'disabled'] as const)

      const deviceName = capture(dependencies.readDeviceName)
      const version = capture(dependencies.readVersion)
      return createAgentSummary({
        serviceRunning: true,
        driverHealthy: addonLoaded === true && connected === true && canControl === true,
        protectionReadable,
        protectionEnabled: protectionEnabled === true,
        maintenanceActive: protectionEnabled === true && protectionLocked === false,
        managementError: typeof lastError === 'string' && lastError.length > 0,
        healthReadFailed,
        edrRuntimeAvailable: edrStatus !== undefined && edrStatus !== null,
        capabilityStates,
        ruleHealthStates,
        highRiskFindingCount: (criticalCount || 0) + (highCount || 0),
        managementConfigured: sourceEnabled === true,
        managementConnected: sourceEnabled === true && sourceRunning === true &&
          typeof lastSuccessAt === 'string' && lastError === null,
        lastSyncAt: typeof lastSuccessAt === 'string' ? lastSuccessAt : null,
        deviceName: typeof deviceName === 'string' ? deviceName : '',
        version: typeof version === 'string' ? version : '',
        eventCount: findingCount || 0,
      })
    },

    events(params: unknown): UserVisibleSecurityEvent[] {
      const limit = parseAgentEventsLimit(params)
      let rawFindings: unknown
      try {
        rawFindings = dependencies.readFindings(limit)
      } catch (cause) {
        throw new Error('AGENT_EVENTS_UNAVAILABLE', { cause })
      }
      try {
        if (!Array.isArray(rawFindings)) throw new Error('AGENT_EVENTS_UNAVAILABLE')
      } catch (cause) {
        throw new Error('AGENT_EVENTS_UNAVAILABLE', { cause })
      }
      const events: UserVisibleSecurityEvent[] = []
      let findingCount: number
      try {
        findingCount = Math.min(rawFindings.length, limit)
      } catch (cause) {
        throw new Error('AGENT_EVENTS_UNAVAILABLE', { cause })
      }
      for (let index = 0; index < findingCount; index += 1) {
        try {
          const event = mapFindingToUserEvent(rawFindings[index])
          if (event) events.push(event)
        } catch {
          // A malformed persisted finding must not break the user event feed.
        }
      }
      return events
    },
  }
}
