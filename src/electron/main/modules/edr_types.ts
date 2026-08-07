export const EDR_SCHEMA_VERSION = 1

export const EDR_CAPABILITY_IDS = [
  'process_snapshot', 'file_sensor', 'network_sensor', 'process_handle_sensor', 'image_load_sensor',
  'registry_sensor', 'scheduled_task_sensor', 'wmi_sensor', 'account_sensor', 'amsi_sensor',
  'command_line_sensor', 'local_persistence_sensors', 'signed_persistence_baseline', 'event_transport',
  'event_reorder_buffer', 'event_store', 'finding_store', 'policy_store', 'incident_store',
  'process_response', 'file_quarantine', 'network_isolation', 'persistence_recovery', 'response_store',
] as const
export type EdrCapabilityId = typeof EDR_CAPABILITY_IDS[number]

export type EdrCapabilityState = 'active' | 'degraded' | 'unsupported'
export type EdrSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type EdrRuleMode = 'disabled' | 'audit' | 'block'
export type EdrResponse = 'observe' | 'alert' | 'block_operation' | 'quarantine' | 'isolate_network'
export type EdrProcessState = 'running' | 'exited'
export type EdrRuleFailureMode = 'audit' | 'fail_closed'
export type EdrNetworkFamily = 'ipv4' | 'ipv6'
export type EdrNetworkProtocol = 'any' | 'tcp' | 'udp'

export const EDR_RESPONSE_ACTIONS = [
  'suspend_process_tree',
  'terminate_process_tree',
  'isolate_network',
  'quarantine_file',
  'rollback_persistence',
  'release_network',
] as const
export type EdrResponseAction = typeof EDR_RESPONSE_ACTIONS[number]

export const EDR_RESPONSE_STATES = [
  'requested',
  'authorized',
  'executing',
  'succeeded',
  'failed',
  'recovered',
] as const
export type EdrResponseState = typeof EDR_RESPONSE_STATES[number]
export type EdrIncidentStatus = 'open' | 'contained' | 'closed'
export type EdrBoundedValue = string | number | boolean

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
  parentSource?: 'kernel' | 'polling'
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
  | 'script_content'
  | 'persistence_drift'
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

export interface EdrIncident {
  schemaVersion: number
  id: string
  severity: EdrSeverity
  status: EdrIncidentStatus
  ruleIds: string[]
  findingIds: string[]
  processKeys: string[]
  firstSeenMs: number
  lastSeenMs: number
  responseIds: string[]
  summary: string
  evidence: Record<string, EdrBoundedValue>
}

export interface EdrResponseRequest {
  schemaVersion: number
  responseId: string
  incidentId: string
  findingId: string
  action: EdrResponseAction
  policyGeneration: number
  requestedAtMs: number
  requestedBy: 'signed_policy' | 'rule_engine' | 'recovery'
  target: Record<string, EdrBoundedValue>
}

export interface EdrResponseRecord {
  schemaVersion: number
  responseId: string
  incidentId: string
  findingId: string
  action: EdrResponseAction
  state: EdrResponseState
  policyGeneration: number
  requestedAtMs: number
  updatedAtMs: number
  attempts: number
  errorCode: string
  target: Record<string, EdrBoundedValue>
  result: Record<string, EdrBoundedValue>
}

export interface EdrRecoveryRecord {
  schemaVersion: number
  recoveryId: string
  responseId: string
  incidentId: string
  findingId: string
  targetKind: 'file' | 'registry' | 'scheduled_task' | 'network_isolation'
  normalizedTarget: string
  originalType: string
  originalValueDigest: string
  aclDigest: string
  actorProcessKey: string
  policyGeneration: number
  fileIdentity: Record<string, EdrBoundedValue>
  createdAtMs: number
  restoredAtMs: number
  validationState: 'pending' | 'validated' | 'rejected' | 'restored'
}

export interface EdrCheckpoint {
  schemaVersion: number
  createdAtMs: number
  lastEventSequence: string
  policyGeneration: number
  processNodes: EdrProcessNode[]
  fileIdentities: Array<Record<string, EdrBoundedValue>>
}

export interface EdrRuleException {
  id: string
  expiresAtMs?: number
  processNames?: string[]
  imagePathPrefixes?: string[]
  publishers?: string[]
  sha256?: string[]
  parentProcessNames?: string[]
  parentImagePathPrefixes?: string[]
  parentPublishers?: string[]
  userSids?: string[]
  sessionIds?: number[]
  commandLinePredicates?: string[]
  targetPrefixes?: string[]
}

export interface EdrRuleConfig {
  id: string
  name: string
  version: number
  enabled: boolean
  mode: EdrRuleMode
  severity: EdrSeverity
  response: EdrResponse
  blockSupported: boolean
  requiredCapabilities: EdrCapabilityId[]
  failureMode: EdrRuleFailureMode
  authorizedActions: EdrResponseAction[]
  exceptions: EdrRuleException[]
}

export interface EdrManagementEndpoint {
  id: string
  purpose: 'policy_source' | 'audit_sink' | 'management'
  family: EdrNetworkFamily
  address: string
  prefixLength: number
  protocol: EdrNetworkProtocol
  port: number
  expiresAtMs: number
}

export interface EdrResponseAuthorization {
  ruleId: string
  actions: EdrResponseAction[]
  maxProcessTreeTargets: number
  deadlineMs: number
  requireManagementBypass: boolean
}

export interface EdrPolicy {
  schemaVersion: number
  policyGeneration: number
  rulePackVersion: string
  issuedAtMs: number
  expiresAtMs: number
  ransomwareWindowMs: number
  ransomwareDistinctFileThreshold: number
  ransomwareDistinctDirectoryThreshold: number
  scriptChainWindowMs: number
  archiveExfilWindowMs: number
  lateralMovementWindowMs: number
  c2ObservationWindowMs: number
  incidentCooldownMs: number
  vulnerableDriverSha256: string[]
  managementEndpoints: EdrManagementEndpoint[]
  responseAuthorizations: EdrResponseAuthorization[]
  rules: EdrRuleConfig[]
}

export interface EdrCapability {
  id: EdrCapabilityId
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
  ruleHealth: EdrRuleHealth[]
}

export interface EdrRuleHealth {
  ruleId: string
  ruleVersion: number
  state: EdrCapabilityState | 'disabled'
  details: string
  lastUpdatedMs: number
  lastEvaluatedMs: number
  evaluationCount: number
  matchCount: number
  exceptionCount: number
  responseSucceeded: number
  responseFailed: number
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
