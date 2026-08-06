export const EDR_SCHEMA_VERSION = 1

export type EdrCapabilityState = 'active' | 'degraded' | 'unsupported'
export type EdrSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type EdrRuleMode = 'disabled' | 'audit' | 'block'
export type EdrResponse = 'observe' | 'alert' | 'block_operation' | 'quarantine' | 'isolate_network'
export type EdrProcessState = 'running' | 'exited'

export interface EdrProcessSnapshot {
  pid: number
  parentPid: number
  createTimeMs: number
  imagePath: string
  processName: string
  available: boolean
  errorCode?: number
}

export interface EdrProcessIdentity {
  available?: boolean
  createTimeMs?: number
  userSid?: string
  userName?: string
  sessionId?: number
  integrityLevel?: string
  signatureTrusted?: boolean
  publisher?: string
  sha256?: string
}

export interface EdrProcessNode extends EdrProcessSnapshot {
  processKey: string
  parentProcessKey: string | null
  state: EdrProcessState
  firstSeenMs: number
  lastSeenMs: number
  exitTimeMs: number | null
  identity?: EdrProcessIdentity
}

export type EdrObservationType =
  | 'process_start'
  | 'process_exit'
  | 'image_load'
  | 'handle_access'
  | 'file_create'
  | 'file_write'
  | 'file_read'
  | 'file_delete'
  | 'file_rename'
  | 'registry_change'
  | 'network_connect'
  | 'content_scan'
  | 'protection_change'
  | 'task_change'
  | 'wmi_activity'
  | 'account_change'
  | 'response_action'

export interface EdrObservation {
  schemaVersion: number
  type: EdrObservationType
  timestampMs: number
  processKey?: string
  pid?: number
  processName?: string
  path?: string
  target?: string
  action?: string
  direction?: string
  channel?: string
  details?: Record<string, unknown>
}

export interface EdrFinding {
  id: string
  schemaVersion: number
  ruleId: string
  ruleName: string
  severity: EdrSeverity
  mode: EdrRuleMode
  response: EdrResponse
  timestampMs: number
  processKey: string | null
  pid: number
  processName: string
  target: string
  summary: string
  evidence: Record<string, unknown>
  policyGeneration: number
}

export interface EdrRuleException {
  id: string
  processNames?: string[]
  imagePathPrefixes?: string[]
  publishers?: string[]
  sha256?: string[]
  parentProcessNames?: string[]
}

export interface EdrRuleConfig {
  id: string
  name: string
  enabled: boolean
  mode: EdrRuleMode
  severity: EdrSeverity
  response: EdrResponse
  blockSupported: boolean
  exceptions: EdrRuleException[]
}

export interface EdrPolicy {
  schemaVersion: number
  policyGeneration: number
  ransomwareWindowMs: number
  ransomwareDistinctFileThreshold: number
  incidentCooldownMs: number
  rules: EdrRuleConfig[]
}

export interface EdrCapability {
  id: string
  name: string
  state: EdrCapabilityState
  details: string
  lastUpdatedMs: number
}

export interface EdrStatus {
  schemaVersion: number
  policyGeneration: number
  processCount: number
  runningProcessCount: number
  findingCount: number
  findingsBySeverity: Record<EdrSeverity, number>
  capabilities: EdrCapability[]
}

export interface EdrTransportEvent {
  type: number
  priority: number
  outcome: number
  flags: number
  sequence: string
  monotonicTime100ns: string
  wallClockTime100ns: string
  processCreateTime100ns: string
  processId: number
  parentProcessId: number
  policyGeneration: number
  bootIdHash: string
  records: EdrTransportRecord[]
  unknownRecordCount: number
}

export interface EdrTransportRecord {
  type: number
  flags: number
  kind: string
  [field: string]: string | number | boolean
}

export interface EdrQueueStats {
  available: boolean
  errorCode: number
  criticalDepth?: number
  criticalCapacity?: number
  criticalDropped?: string
  criticalHighWater?: number
  normalDepth?: number
  normalCapacity?: number
  normalDropped?: string
  normalHighWater?: number
  lastSequence?: string
}

export interface EdrTransportAcceptResult {
  accepted: boolean
  lost: number
}

export interface EdrTransportHealth {
  state: EdrCapabilityState
  details: string
  metrics: {
    lastSequence: string
    sequenceGaps: string
    duplicates: string
    malformed: string
    criticalDropped: string
    normalDropped: string
    criticalDepth: number
    normalDepth: number
  }
}
