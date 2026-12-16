import type {
  ImAdapterHealth,
  ImApplicationProfile,
  ImEditorIdentity,
  ImTextPolicy,
  ImTextVerdict,
} from './types'

export * from './types'

type PlainRecord = Record<string, unknown>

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

const platforms = new Set(['windows', 'linux', 'macos'])
const architectures = new Set(['x86', 'x64', 'arm64'])

export function parseImApplicationProfile(value: unknown): ImApplicationProfile {
  const invalid = (): never => { throw new Error('IM_APPLICATION_PROFILE_INVALID') }
  if (!record(value)) invalid()
  const source = value as PlainRecord
  if ((!exact(source, ['schemaVersion', 'adapterId', 'platforms', 'process', 'capabilityProbe']) &&
       !exact(source, ['schemaVersion', 'adapterId', 'platforms', 'process', 'capabilityProbe', 'sendGesture'])) ||
      (source.sendGesture !== undefined && source.sendGesture !== 'enter' && source.sendGesture !== 'ctrl-enter') ||
      source.schemaVersion !== 1 || !bounded(source.adapterId, 1, 128, /^[A-Za-z0-9._:-]+$/u) ||
      !strings(source.platforms, 3, 16, platforms, false)) invalid()
  if (!record(source.process) || !exact(source.process, ['names', 'publishers', 'architectures']) ||
      !strings(source.process.names, 16, 128, undefined, false) || source.process.names.some(name => /[*?]/u.test(name)) ||
      !strings(source.process.publishers, 16, 256, undefined, false) ||
      !strings(source.process.architectures, 3, 8, architectures, false)) invalid()
  if (!record(source.capabilityProbe) ||
      !exact(source.capabilityProbe, ['requireReadableEditor', 'requireCancelableSend']) ||
      typeof source.capabilityProbe.requireReadableEditor !== 'boolean' ||
      typeof source.capabilityProbe.requireCancelableSend !== 'boolean') invalid()
  return structuredClone(value) as ImApplicationProfile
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
    if (!exact(entry, ['id', 'terms', 'minMatches']) ||
        !bounded(entry.id, 1, 128, /^[A-Za-z0-9._:-]+$/u) || dictionaryIds.has(entry.id) ||
        !strings(entry.terms, 256, 256, undefined, false) || !positiveInteger(entry.minMatches, entry.terms.length)) invalid()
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

function validEditorIdentity(value: PlainRecord): value is PlainRecord & ImEditorIdentity {
  return platforms.has(String(value.platform)) && positiveInteger(value.processId, 0xffff_ffff) &&
    bounded(value.processInstanceId, 1, 128, /^[A-Za-z0-9:._-]+$/u) &&
    bounded(value.targetId, 1, 256, /^[A-Za-z0-9:._-]+$/u) &&
    bounded(value.surfaceId, 1, 256, /^[A-Za-z0-9:._-]+$/u) &&
    bounded(value.editorId, 1, 256, /^[A-Za-z0-9:._-]+$/u) && nonNegativeInteger(value.contentRevision)
}

export function parseImTextVerdict(value: unknown): ImTextVerdict {
  const invalid = (): never => { throw new Error('IM_VERDICT_INVALID') }
  const required = ['schemaVersion', 'platform', 'processId', 'processInstanceId', 'targetId', 'surfaceId', 'editorId',
    'contentRevision', 'contentSha256', 'policyGeneration', 'action', 'ruleIds', 'createdAtMonotonicMs', 'expiresAtMonotonicMs']
  if (!record(value)) invalid()
  const source = value as PlainRecord
  if ((!exact(source, required) && !exact(source, [...required, 'classification'])) || source.schemaVersion !== 1 ||
      !validEditorIdentity(source) || !bounded(source.contentSha256, 64, 64, /^[a-f0-9]{64}$/u) ||
      !positiveInteger(source.policyGeneration, 0xffff_ffff) || !['allow', 'audit', 'block'].includes(String(source.action)) ||
      !strings(source.ruleIds, 32, 128) || !nonNegativeInteger(source.createdAtMonotonicMs) ||
      !positiveInteger(source.expiresAtMonotonicMs) || Number(source.expiresAtMonotonicMs) <= Number(source.createdAtMonotonicMs)) invalid()
  if (source.classification !== undefined && (!record(source.classification) ||
      !exact(source.classification, ['label', 'level']) || !bounded(source.classification.label, 1, 128) ||
      !positiveInteger(source.classification.level, 100))) invalid()
  return structuredClone(value) as ImTextVerdict
}

export function parseImAdapterHealth(value: unknown): ImAdapterHealth {
  const invalid = (): never => { throw new Error('IM_HEALTH_INVALID') }
  if (!record(value)) invalid()
  const source = value as PlainRecord
  if (!exact(source, ['schemaVersion', 'adapterId', 'platform', 'state', 'architecture', 'processId',
    'processInstanceId', 'policyGeneration', 'lastProbeAt', 'lastErrorCode']) || source.schemaVersion !== 1 ||
      !bounded(source.adapterId, 1, 128, /^[A-Za-z0-9._:-]+$/u) || !platforms.has(String(source.platform)) ||
      !['active', 'audit_only', 'unsupported', 'degraded', 'disabled'].includes(String(source.state)) ||
      !architectures.has(String(source.architecture)) || !nonNegativeInteger(source.processId, 0xffff_ffff) ||
      !(source.processId === 0 ? source.processInstanceId === '' : bounded(source.processInstanceId, 1, 128)) ||
      !nonNegativeInteger(source.policyGeneration, 0xffff_ffff) || !iso(source.lastProbeAt) ||
      !(source.lastErrorCode === null || bounded(source.lastErrorCode, 1, 128, /^[A-Z0-9_:-]+$/u))) invalid()
  return structuredClone(value) as ImAdapterHealth
}
