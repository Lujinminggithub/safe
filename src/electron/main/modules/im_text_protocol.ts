type PlainRecord = Record<string, unknown>

export { parseImApplicationProfile } from '../im_text/domain/protocol'

export type ImArchitecture = 'x86' | 'x64'
export type ImAdapterState = 'active' | 'audit_only' | 'unsupported' | 'degraded' | 'disabled'
export type ImTextAction = 'allow' | 'audit' | 'block'

export interface ImApplicationDescriptor {
  schemaVersion: 1
  adapterId: string
  process: { names: string[]; publishers: string[]; architectures: ImArchitecture[] }
  windows: { topLevelClasses: string[]; titlePatterns: string[] }
  editor: {
    automationIds: string[]
    controlTypes: Array<'Edit' | 'Document'>
    patterns: Array<'TextPattern' | 'ValuePattern'>
    allowStandardEditFallback: boolean
  }
  send: {
    automationIds: string[]
    names: string[]
    keyboardGestures: Array<'Enter' | 'Ctrl+Enter'>
    newlineGestures: Array<'Enter' | 'Ctrl+Enter'>
  }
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

export interface ImEditorIdentity {
  sessionId: number
  processId: number
  processCreateTimeMs: number
  topLevelWindow: string
  editorRuntimeId: string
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
  state: ImAdapterState
  architecture: ImArchitecture
  processId: number
  processCreateTimeMs: number
  policyGeneration: number
  lastProbeAt: string
  lastErrorCode: string | null
}

export interface ImTextAuditEvent {
  schemaVersion: 1
  adapterId: string
  processId: number
  processCreateTimeMs: number
  action: ImTextAction
  contentSha256: string
  ruleIds: string[]
  policyGeneration: number
  occurredAt: string
}

function record(value: unknown): value is PlainRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function exact(value: PlainRecord, fields: readonly string[]): boolean {
  const actual = Object.keys(value).sort()
  const expected = [...fields].sort()
  return actual.length === expected.length && actual.every((field, index) => field === expected[index])
}

function bounded(value: unknown, minimum: number, maximum: number, pattern?: RegExp): value is string {
  return typeof value === 'string' && value.length >= minimum && value.length <= maximum &&
    !/[\u0000-\u001f\u007f]/u.test(value) && (!pattern || pattern.test(value))
}

function strings(value: unknown, maximumItems: number, maximumLength: number,
    allowed?: ReadonlySet<string>, allowEmpty = true): value is string[] {
  if (!Array.isArray(value) || value.length > maximumItems || (!allowEmpty && value.length === 0)) return false
  const seen = new Set<string>()
  for (const item of value) {
    if (!bounded(item, 1, maximumLength) || (allowed && !allowed.has(item)) || seen.has(item)) return false
    seen.add(item)
  }
  return true
}

function positiveInteger(value: unknown, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return Number.isSafeInteger(value) && Number(value) > 0 && Number(value) <= maximum
}

function nonNegativeInteger(value: unknown, maximum = Number.MAX_SAFE_INTEGER): value is number {
  return Number.isSafeInteger(value) && Number(value) >= 0 && Number(value) <= maximum
}

function iso(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value
}

export function parseImApplicationDescriptor(value: unknown): ImApplicationDescriptor {
  const code = (suffix: string): never => { throw new Error(`IM_DESCRIPTOR_${suffix}_INVALID`) }
  if (!record(value)) code('FIELDS')
  const source = value as PlainRecord
  if (!exact(source, ['schemaVersion', 'adapterId', 'process', 'windows', 'editor', 'send', 'capabilityProbe']) ||
      source.schemaVersion !== 1 || !bounded(source.adapterId, 1, 128, /^[A-Za-z0-9._:-]+$/u)) code('FIELDS')
  const process = source.process
  if (!record(process) || !exact(process, ['names', 'publishers', 'architectures']) ||
      !strings(process.names, 16, 128, undefined, false) || process.names.some((name) => /[*?]/u.test(name)) ||
      !strings(process.publishers, 16, 256, undefined, false) ||
      !strings(process.architectures, 2, 3, new Set(['x86', 'x64']), false)) code('PROCESS')
  const windows = source.windows
  if (!record(windows) || !exact(windows, ['topLevelClasses', 'titlePatterns']) ||
      !strings(windows.topLevelClasses, 32, 256) || !strings(windows.titlePatterns, 32, 256)) code('WINDOWS')
  const editor = source.editor
  if (!record(editor) || !exact(editor, ['automationIds', 'controlTypes', 'patterns', 'allowStandardEditFallback']) ||
      !strings(editor.automationIds, 32, 256) ||
      !strings(editor.controlTypes, 2, 16, new Set(['Edit', 'Document']), false) ||
      !strings(editor.patterns, 2, 32, new Set(['TextPattern', 'ValuePattern']), false) ||
      typeof editor.allowStandardEditFallback !== 'boolean') code('EDITOR')
  const send = source.send
  if (!record(send) || !exact(send, ['automationIds', 'names', 'keyboardGestures', 'newlineGestures']) ||
      !strings(send.automationIds, 32, 256) || !strings(send.names, 32, 128) ||
      !strings(send.keyboardGestures, 2, 16, new Set(['Enter', 'Ctrl+Enter']), false) ||
      !strings(send.newlineGestures, 2, 16, new Set(['Enter', 'Ctrl+Enter']), false)) code('SEND')
  const probe = source.capabilityProbe
  if (!record(probe) || !exact(probe, ['requireReadableEditor', 'requireCancelableSend']) ||
      typeof probe.requireReadableEditor !== 'boolean' || typeof probe.requireCancelableSend !== 'boolean') code('CAPABILITY')
  return structuredClone(value) as ImApplicationDescriptor
}

export function parseImTextPolicy(value: unknown): ImTextPolicy {
  const invalid = (): never => { throw new Error('IM_POLICY_INVALID') }
  if (!record(value)) invalid()
  const source = value as PlainRecord
  if (!exact(source, ['schemaVersion', 'enabled', 'failureMode', 'keywords', 'regexPatterns',
    'dictionaries', 'labels', 'maximumCharacters', 'verdictTtlMs']) || source.schemaVersion !== 1 ||
      typeof source.enabled !== 'boolean' || !['audit', 'block'].includes(String(source.failureMode)) ||
      !strings(source.keywords, 128, 256) || !strings(source.regexPatterns, 64, 1024) ||
      !positiveInteger(source.maximumCharacters, 32_768) || !positiveInteger(source.verdictTtlMs, 60_000) ||
      !Array.isArray(source.dictionaries) || source.dictionaries.length > 32 ||
      !Array.isArray(source.labels) || source.labels.length > 32) invalid()
  const dictionaryIds = new Set<string>()
  for (const item of source.dictionaries as unknown[]) {
    if (!record(item)) invalid()
    const entry = item as PlainRecord
    if (!exact(entry, ['id', 'terms', 'minMatches']) || !bounded(entry.id, 1, 128, /^[A-Za-z0-9._:-]+$/u) ||
        dictionaryIds.has(entry.id) || !strings(entry.terms, 256, 256, undefined, false) ||
        !positiveInteger(entry.minMatches, entry.terms.length)) invalid()
    dictionaryIds.add(String(entry.id))
  }
  const labelIds = new Set<string>()
  for (const item of source.labels as unknown[]) {
    if (!record(item)) invalid()
    const entry = item as PlainRecord
    if (!exact(entry, ['id', 'name', 'level', 'patterns', 'minMatches']) ||
        !bounded(entry.id, 1, 128, /^[A-Za-z0-9._:-]+$/u) || labelIds.has(entry.id) ||
        !bounded(entry.name, 1, 128) || !positiveInteger(entry.level, 100) ||
        !strings(entry.patterns, 128, 256, undefined, false) || !positiveInteger(entry.minMatches, entry.patterns.length)) invalid()
    labelIds.add(String(entry.id))
  }
  return structuredClone(value) as ImTextPolicy
}

function validEditorIdentity(value: PlainRecord): boolean {
  return positiveInteger(value.sessionId, 0xffff_ffff) && positiveInteger(value.processId, 0xffff_ffff) &&
    positiveInteger(value.processCreateTimeMs) && bounded(value.topLevelWindow, 1, 32, /^0x[a-fA-F0-9]+$/u) &&
    bounded(value.editorRuntimeId, 1, 256, /^[A-Za-z0-9:._-]+$/u) && nonNegativeInteger(value.contentRevision)
}

export function parseImTextVerdict(value: unknown): ImTextVerdict {
  const invalid = (): never => { throw new Error('IM_VERDICT_INVALID') }
  const required = ['schemaVersion', 'sessionId', 'processId', 'processCreateTimeMs', 'topLevelWindow', 'editorRuntimeId',
    'contentRevision', 'contentSha256', 'policyGeneration', 'action', 'ruleIds', 'createdAtMonotonicMs', 'expiresAtMonotonicMs']
  if (!record(value)) invalid()
  const source = value as PlainRecord
  if ((!exact(source, required) && !exact(source, [...required, 'classification'])) || source.schemaVersion !== 1 ||
      !validEditorIdentity(source) || !bounded(source.contentSha256, 64, 64, /^[a-f0-9]{64}$/u) ||
      !positiveInteger(source.policyGeneration, 0xffff_ffff) || !['allow', 'audit', 'block'].includes(String(source.action)) ||
      !strings(source.ruleIds, 32, 128) || !nonNegativeInteger(source.createdAtMonotonicMs) ||
      !positiveInteger(source.expiresAtMonotonicMs) || Number(source.expiresAtMonotonicMs) <= Number(source.createdAtMonotonicMs)) invalid()
  if (source.classification !== undefined && (!record(source.classification) || !exact(source.classification, ['label', 'level']) ||
      !bounded(source.classification.label, 1, 128) || !positiveInteger(source.classification.level, 100))) invalid()
  return structuredClone(value) as ImTextVerdict
}

export function parseImAdapterHealth(value: unknown): ImAdapterHealth {
  const invalid = (): never => { throw new Error('IM_HEALTH_INVALID') }
  if (!record(value)) invalid()
  const source = value as PlainRecord
  if (!exact(source, ['schemaVersion', 'adapterId', 'state', 'architecture', 'processId',
    'processCreateTimeMs', 'policyGeneration', 'lastProbeAt', 'lastErrorCode']) || source.schemaVersion !== 1 ||
      !bounded(source.adapterId, 1, 128, /^[A-Za-z0-9._:-]+$/u) ||
      !['active', 'audit_only', 'unsupported', 'degraded', 'disabled'].includes(String(source.state)) ||
      !['x86', 'x64'].includes(String(source.architecture)) || !nonNegativeInteger(source.processId, 0xffff_ffff) ||
      !nonNegativeInteger(source.processCreateTimeMs) || !nonNegativeInteger(source.policyGeneration, 0xffff_ffff) ||
      !iso(source.lastProbeAt) || !(source.lastErrorCode === null || bounded(source.lastErrorCode, 1, 128, /^[A-Z0-9_:-]+$/u))) invalid()
  return structuredClone(value) as ImAdapterHealth
}
