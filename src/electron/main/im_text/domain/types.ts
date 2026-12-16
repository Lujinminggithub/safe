export type ImPlatform = 'windows' | 'linux' | 'macos'
export type ImArchitecture = 'x86' | 'x64' | 'arm64'
export type ImAdapterState = 'active' | 'audit_only' | 'unsupported' | 'degraded' | 'disabled'
export type ImTextAction = 'allow' | 'audit' | 'block'

export interface ImApplicationProfile {
  schemaVersion: 1
  adapterId: string
  sendGesture?: 'enter' | 'ctrl-enter'
  platforms: ImPlatform[]
  process: { names: string[]; publishers: string[]; architectures: ImArchitecture[] }
  capabilityProbe: { requireReadableEditor: boolean; requireCancelableSend: boolean }
}

export interface ImTextDictionary {
  id: string
  terms: string[]
  minMatches: number
}

export interface ImTextLabel {
  id: string
  name: string
  level: number
  patterns: string[]
  minMatches: number
}

export interface ImTextPolicy {
  schemaVersion: 1
  enabled: boolean
  failureMode: 'audit' | 'block'
  keywords: string[]
  regexPatterns: string[]
  dictionaries: ImTextDictionary[]
  labels: ImTextLabel[]
  maximumCharacters: number
  verdictTtlMs: number
}

export interface ImTargetIdentity {
  platform: ImPlatform
  processId: number
  processInstanceId: string
  targetId: string
  surfaceId: string
  editorId: string
}

export interface ImEditorIdentity extends ImTargetIdentity {
  contentRevision: number
}

export interface ImTextSnapshotMetadata extends ImEditorIdentity {
  contentSha256: string
  policyGeneration: number
}

export interface ImTextVerdict extends ImTextSnapshotMetadata {
  schemaVersion: 1
  action: ImTextAction
  ruleIds: string[]
  classification?: { label: string; level: number }
  createdAtMonotonicMs: number
  expiresAtMonotonicMs: number
}

export interface ImAdapterHealth {
  schemaVersion: 1
  adapterId: string
  platform: ImPlatform
  state: ImAdapterState
  architecture: ImArchitecture
  processId: number
  processInstanceId: string
  policyGeneration: number
  lastProbeAt: string
  lastErrorCode: string | null
}

export interface ImTextAuditEvent {
  schemaVersion: 1
  adapterId: string
  platform: ImPlatform
  processId: number
  processInstanceId: string
  action: ImTextAction
  contentSha256: string
  ruleIds: string[]
  policyGeneration: number
  occurredAt: string
}
