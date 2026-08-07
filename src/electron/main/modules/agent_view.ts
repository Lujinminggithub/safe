import { createHash } from 'node:crypto'
import type { EdrFinding } from './edr_types'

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

function eventSeverity(severity: EdrFinding['severity']): UserVisibleSecurityEvent['severity'] {
  if (severity === 'critical' || severity === 'high' || severity === 'info') return severity
  return 'warning'
}

function eventTitle(severity: UserVisibleSecurityEvent['severity']): string {
  switch (severity) {
    case 'critical': return 'Critical security activity detected'
    case 'high': return 'High-risk security activity detected'
    case 'warning': return 'Suspicious activity detected'
    default: return 'Security activity observed'
  }
}

function eventOutcome(finding: EdrFinding): UserVisibleSecurityEvent['outcome'] {
  if (finding.response === 'quarantine' || finding.response === 'isolate_network') return 'contained'
  if (finding.mode === 'block' || finding.response === 'block_operation') return 'blocked'
  return 'observed'
}

export function mapFindingToUserEvent(finding: EdrFinding): UserVisibleSecurityEvent {
  const severity = eventSeverity(finding.severity)
  const timestampMs = Number.isFinite(finding.timestampMs) && finding.timestampMs >= 0 &&
    finding.timestampMs <= 8_640_000_000_000_000
    ? finding.timestampMs
    : 0
  return {
    id: `event-${createHash('sha256').update(String(finding.id), 'utf8').digest('hex').slice(0, 24)}`,
    timestamp: new Date(timestampMs).toISOString(),
    severity,
    title: eventTitle(severity),
    application: cleanDisplayText(finding.processName, 'Unknown application', 260),
    target: cleanDisplayText(finding.target, 'This device', 1024),
    outcome: eventOutcome(finding),
  }
}

export function evaluateAgentUserState(input: AgentSummaryInput): AgentUserState {
  if (input.maintenanceActive) return 'maintenance'
  if (!input.serviceRunning || !input.driverHealthy || !input.protectionReadable ||
      !input.protectionEnabled || !input.edrRuntimeAvailable) return 'repair_required'
  if (input.managementError || input.highRiskFindingCount > 0 ||
      input.capabilityStates.includes('degraded') || input.ruleHealthStates.includes('degraded')) {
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
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

export function parseAgentEventsLimit(params: unknown): number {
  if (params === undefined) return 50
  if (!isPlainParams(params)) throw new Error('AGENT_EVENTS_PARAMS_INVALID')
  const keys = Object.keys(params)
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
  if (!isPlainParams(params) || Object.keys(params).length !== 0) {
    throw new Error('AGENT_SUMMARY_PARAMS_INVALID')
  }
}
