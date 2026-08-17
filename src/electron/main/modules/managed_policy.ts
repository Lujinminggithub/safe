import { isProxy } from 'node:util/types'

export type ManagedSignatureAlgorithm = 'ed25519' | 'rsa-sha256'

export interface ManagedAgentPolicy {
  readonly collection?: {
    readonly processes?: boolean
    readonly files?: boolean
    readonly network?: boolean
    readonly securityEvents?: boolean
  }
  readonly retention?: {
    readonly eventDays?: number
    readonly maxBytes?: number
  }
  readonly upload?: {
    readonly enabled?: boolean
    readonly batchSize?: number
    readonly intervalSeconds?: number
  }
  readonly update?: {
    readonly channel?: string
    readonly automatic?: boolean
  }
  readonly notifications?: {
    readonly enabled?: boolean
    readonly minimumSeverity?: string
    readonly displaySeconds?: number
  }
}

export interface ManagedResponseRulePolicy {
  readonly ruleId?: string
  readonly actions?: readonly string[]
  readonly maxTargets?: number
  readonly timeoutMs?: number
  readonly failureMode?: string
}

export interface ManagedResponsesPolicy {
  readonly defaults?: Omit<ManagedResponseRulePolicy, 'ruleId'>
  readonly rules?: readonly ManagedResponseRulePolicy[]
}

export interface ManagedManagementPolicy {
  readonly endpoints?: readonly {
    readonly id?: string
    readonly httpsUrl?: string
    readonly websocketUrl?: string
    readonly priority?: number
  }[]
  readonly tls?: {
    readonly minimumVersion?: string
    readonly requireMutualTls?: boolean
    readonly trustAnchorIds?: readonly string[]
  }
  readonly connection?: {
    readonly heartbeatSeconds?: number
    readonly pollIntervalSeconds?: number
    readonly requestTimeoutMs?: number
    readonly maxBackoffSeconds?: number
  }
  readonly bypass?: {
    readonly addresses?: readonly string[]
    readonly ports?: readonly number[]
  }
  readonly migration?: {
    readonly fromOrigin: string
    readonly toOrigin: string
    readonly trustAnchorSha256: string
    readonly effectiveAt: string
    readonly rollbackUntil: string
  }
}

export interface ManagedPolicyEnvelope {
  schemaVersion: 1
  tenantId: string
  deviceId: string
  generation: number
  issuedAt: string
  expiresAt: string
  minimumAgentVersion: string
  agent: ManagedAgentPolicy
  protection: Record<string, unknown>
  detections: Record<string, unknown>
  responses: ManagedResponsesPolicy
  management: ManagedManagementPolicy
  signature: {
    algorithm: ManagedSignatureAlgorithm
    keyId: string
    value: string
  }
}

const MAX_ENVELOPE_BYTES = 4 * 1024 * 1024
const MAX_IDENTIFIER_LENGTH = 128
const MAX_SIGNATURE_BYTES = 8192
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000
const MAX_VALIDITY_MS = 30 * 24 * 60 * 60 * 1000
const VERSION_PATTERN = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?$/
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function isBoundedIdentifier(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= MAX_IDENTIFIER_LENGTH
}

const ENVELOPE_FIELDS = [
  'schemaVersion', 'tenantId', 'deviceId', 'generation', 'issuedAt', 'expiresAt', 'minimumAgentVersion',
  'agent', 'protection', 'detections', 'responses', 'management', 'signature',
] as const
type ManagedPolicyEnvelopeField = typeof ENVELOPE_FIELDS[number]
export type CapturedManagedPolicyEnvelope = {
  readonly [Field in ManagedPolicyEnvelopeField]: unknown
}
const SIGNATURE_FIELDS = ['algorithm', 'keyId', 'value'] as const
const AGENT_FIELDS = ['collection', 'retention', 'upload', 'update', 'notifications'] as const
export const AGENT_COLLECTION_FIELDS = ['processes', 'files', 'network', 'securityEvents'] as const
export const AGENT_RETENTION_FIELDS = ['eventDays', 'maxBytes'] as const
export const AGENT_UPLOAD_FIELDS = ['enabled', 'batchSize', 'intervalSeconds'] as const
export const AGENT_UPDATE_FIELDS = ['channel', 'automatic'] as const
export const AGENT_NOTIFICATION_FIELDS = ['enabled', 'minimumSeverity', 'displaySeconds'] as const
const RESPONSE_FIELDS = ['defaults', 'rules'] as const
export const RESPONSE_RULE_FIELDS = ['ruleId', 'actions', 'maxTargets', 'timeoutMs', 'failureMode'] as const
export const RESPONSE_DEFAULT_FIELDS = ['actions', 'maxTargets', 'timeoutMs', 'failureMode'] as const
const MANAGEMENT_FIELDS = ['endpoints', 'tls', 'connection', 'bypass', 'migration'] as const
export const MANAGEMENT_ENDPOINT_FIELDS = ['id', 'httpsUrl', 'websocketUrl', 'priority'] as const
export const MANAGEMENT_TLS_FIELDS = ['minimumVersion', 'requireMutualTls', 'trustAnchorIds'] as const
export const MANAGEMENT_CONNECTION_FIELDS = [
  'heartbeatSeconds', 'pollIntervalSeconds', 'requestTimeoutMs', 'maxBackoffSeconds',
] as const
export const MANAGEMENT_BYPASS_FIELDS = ['addresses', 'ports'] as const
export const MANAGEMENT_MIGRATION_FIELDS = [
  'fromOrigin', 'toOrigin', 'trustAnchorSha256', 'effectiveAt', 'rollbackUntil',
] as const
const MAX_SCHEMA_ERROR_LENGTH = 256

export function ownDataValue<T = unknown>(source: object, key: PropertyKey): T | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(source, key)
  return descriptor && Object.hasOwn(descriptor, 'value') ? descriptor.value as T : undefined
}

function cloneOwnJsonValueInternal(value: unknown, ancestors: Set<object>): unknown {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') return Number.isFinite(value) ? value : nonJsonValue()
  if (typeof value !== 'object' || isProxy(value) || ancestors.has(value)) return nonJsonValue()

  ancestors.add(value)
  try {
    if (Array.isArray(value)) {
      const clone: unknown[] = []
      for (let index = 0; index < value.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
        if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return nonJsonValue()
        clone.push(cloneOwnJsonValueInternal(descriptor.value, ancestors))
      }
      return clone
    }

    if (!isPlainObject(value)) return nonJsonValue()
    const clone = Object.create(null) as Record<string, unknown>
    for (const key of Object.keys(value)) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key)
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return nonJsonValue()
      Object.defineProperty(clone, key, {
        value: cloneOwnJsonValueInternal(descriptor.value, ancestors),
        enumerable: true,
        configurable: true,
        writable: true,
      })
    }
    return clone
  } finally {
    ancestors.delete(value)
  }
}

export function cloneOwnJsonValue<T>(value: T): T {
  return cloneOwnJsonValueInternal(value, new Set<object>()) as T
}

export function captureManagedPolicyEnvelope(value: object): CapturedManagedPolicyEnvelope {
  return Object.fromEntries(ENVELOPE_FIELDS.map((field) => [field, ownDataValue(value, field)])) as
    CapturedManagedPolicyEnvelope
}

export function formatManagedPolicyUnknownFieldError(code: string, path: string, field: string): string {
  const safeCode = /^MANAGED_POLICY_[A-Z_]{1,96}$/.test(code) ? code : 'MANAGED_POLICY_FIELD_UNKNOWN'
  const safePath = /^[A-Za-z0-9_.\[\]-]{0,160}$/.test(path) ? path : 'field'
  const segment = /^[A-Za-z0-9_-]{1,64}$/.test(field) ? field : '<unknown>'
  const result = safePath ? safePath + '.' + segment : segment
  return (safeCode + ':' + result).slice(0, MAX_SCHEMA_ERROR_LENGTH)
}

function addUnknownFields(
  value: unknown,
  allowedFields: readonly string[],
  path: string,
  add: (code: string) => void,
): void {
  if (!isPlainObject(value)) return
  const allowed = new Set(allowedFields)
  for (const field of Object.keys(value)) {
    if (!allowed.has(field)) add(formatManagedPolicyUnknownFieldError('MANAGED_POLICY_FIELD_UNKNOWN', path, field))
  }
}

function validateEnvelopeSchema(
  value: Record<string, unknown>,
  captured: CapturedManagedPolicyEnvelope,
  add: (code: string) => void,
): void {
  addUnknownFields(value, ENVELOPE_FIELDS, '', add)
  addUnknownFields(captured.signature, SIGNATURE_FIELDS, 'signature', add)

  const agent = isPlainObject(captured.agent) ? captured.agent : undefined
  addUnknownFields(agent, AGENT_FIELDS, 'agent', add)
  addUnknownFields(agent?.collection, AGENT_COLLECTION_FIELDS, 'agent.collection', add)
  addUnknownFields(agent?.retention, AGENT_RETENTION_FIELDS, 'agent.retention', add)
  addUnknownFields(agent?.upload, AGENT_UPLOAD_FIELDS, 'agent.upload', add)
  addUnknownFields(agent?.update, AGENT_UPDATE_FIELDS, 'agent.update', add)
  addUnknownFields(agent?.notifications, AGENT_NOTIFICATION_FIELDS, 'agent.notifications', add)

  const responses = isPlainObject(captured.responses) ? captured.responses : undefined
  addUnknownFields(responses, RESPONSE_FIELDS, 'responses', add)
  addUnknownFields(responses?.defaults, RESPONSE_DEFAULT_FIELDS, 'responses.defaults', add)
  if (Array.isArray(responses?.rules)) {
    responses.rules.forEach((rule, index) => {
      addUnknownFields(rule, RESPONSE_RULE_FIELDS, 'responses.rules[' + index + ']', add)
    })
  }

  const management = isPlainObject(captured.management) ? captured.management : undefined
  addUnknownFields(management, MANAGEMENT_FIELDS, 'management', add)
  if (Array.isArray(management?.endpoints)) {
    management.endpoints.forEach((endpoint, index) => {
      addUnknownFields(endpoint, MANAGEMENT_ENDPOINT_FIELDS, 'management.endpoints[' + index + ']', add)
    })
  }
  addUnknownFields(management?.tls, MANAGEMENT_TLS_FIELDS, 'management.tls', add)
  addUnknownFields(management?.connection, MANAGEMENT_CONNECTION_FIELDS, 'management.connection', add)
  addUnknownFields(management?.bypass, MANAGEMENT_BYPASS_FIELDS, 'management.bypass', add)
  addUnknownFields(management?.migration, MANAGEMENT_MIGRATION_FIELDS, 'management.migration', add)
}

function hasOnlyOptionalTypes(
  value: unknown,
  booleanFields: readonly string[] = [],
  numberFields: readonly string[] = [],
  stringFields: readonly string[] = [],
): boolean {
  if (!isPlainObject(value)) return false
  return booleanFields.every((field) => value[field] === undefined || typeof value[field] === 'boolean') &&
    numberFields.every((field) => value[field] === undefined ||
      (typeof value[field] === 'number' && Number.isFinite(value[field]))) &&
    stringFields.every((field) => value[field] === undefined || typeof value[field] === 'string')
}

function isStringArray(value: unknown): boolean {
  return Array.isArray(value) && value.every((item) => typeof item === 'string')
}

function isNumberArray(value: unknown): boolean {
  return Array.isArray(value) && value.every((item) => typeof item === 'number' && Number.isFinite(item))
}

function isManagedAgentPolicy(value: unknown): boolean {
  if (!isPlainObject(value)) return false
  return (value.collection === undefined ||
      hasOnlyOptionalTypes(value.collection, AGENT_COLLECTION_FIELDS)) &&
    (value.retention === undefined ||
      hasOnlyOptionalTypes(value.retention, [], AGENT_RETENTION_FIELDS)) &&
    (value.upload === undefined ||
      hasOnlyOptionalTypes(value.upload, ['enabled'], ['batchSize', 'intervalSeconds'])) &&
    (value.update === undefined ||
      hasOnlyOptionalTypes(value.update, ['automatic'], [], ['channel'])) &&
    (value.notifications === undefined ||
      hasOnlyOptionalTypes(value.notifications, ['enabled'], ['displaySeconds'], ['minimumSeverity']))
}

function isManagedResponseRule(value: unknown, allowRuleId: boolean): boolean {
  if (!isPlainObject(value)) return false
  return (!allowRuleId || value.ruleId === undefined || typeof value.ruleId === 'string') &&
    (value.actions === undefined || isStringArray(value.actions)) &&
    (value.maxTargets === undefined || (typeof value.maxTargets === 'number' && Number.isFinite(value.maxTargets))) &&
    (value.timeoutMs === undefined || (typeof value.timeoutMs === 'number' && Number.isFinite(value.timeoutMs))) &&
    (value.failureMode === undefined || typeof value.failureMode === 'string')
}

function isManagedResponsesPolicy(value: unknown): boolean {
  if (!isPlainObject(value)) return false
  return (value.defaults === undefined || isManagedResponseRule(value.defaults, false)) &&
    (value.rules === undefined || (Array.isArray(value.rules) &&
      value.rules.every((rule) => isManagedResponseRule(rule, true))))
}

function isManagedManagementPolicy(value: unknown): boolean {
  if (!isPlainObject(value)) return false
  const endpointsValid = value.endpoints === undefined || (Array.isArray(value.endpoints) &&
    value.endpoints.every((endpoint) => hasOnlyOptionalTypes(endpoint, [], ['priority'],
      ['id', 'httpsUrl', 'websocketUrl'])))
  const tls = isPlainObject(value.tls) ? value.tls : undefined
  const tlsValid = value.tls === undefined || (!!tls &&
    hasOnlyOptionalTypes(tls, ['requireMutualTls'], [], ['minimumVersion']) &&
    (tls.trustAnchorIds === undefined || isStringArray(tls.trustAnchorIds)))
  const connectionValid = value.connection === undefined ||
    hasOnlyOptionalTypes(value.connection, [], MANAGEMENT_CONNECTION_FIELDS)
  const bypass = isPlainObject(value.bypass) ? value.bypass : undefined
  const bypassValid = value.bypass === undefined || (!!bypass &&
    (bypass.addresses === undefined || isStringArray(bypass.addresses)) &&
    (bypass.ports === undefined || isNumberArray(bypass.ports)))
  const migration = isPlainObject(value.migration) ? value.migration : undefined
  const migrationValid = value.migration === undefined || (!!migration &&
    Object.keys(migration).length === MANAGEMENT_MIGRATION_FIELDS.length &&
    MANAGEMENT_MIGRATION_FIELDS.every((field) => typeof migration[field] === 'string') &&
    isHttpsOrigin(migration.fromOrigin) && isHttpsOrigin(migration.toOrigin) &&
    /^[a-f0-9]{64}$/u.test(String(migration.trustAnchorSha256)) &&
    parseIsoDate(migration.effectiveAt) !== null && parseIsoDate(migration.rollbackUntil) !== null &&
    Date.parse(String(migration.rollbackUntil)) > Date.parse(String(migration.effectiveAt)))
  return endpointsValid && tlsValid && connectionValid && bypassValid && migrationValid
}

function isHttpsOrigin(value: unknown): boolean {
  if (typeof value !== 'string') return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.origin === value && !url.username && !url.password &&
      url.pathname === '/' && !url.search && !url.hash
  } catch { return false }
}

export function compareManagedAgentVersions(left: string, right: string): number | null {
  if (!VERSION_PATTERN.test(left) || !VERSION_PATTERN.test(right)) return null
  const leftParts = left.split('.').map(Number)
  const rightParts = right.split('.').map(Number)
  while (leftParts.length < 4) leftParts.push(0)
  while (rightParts.length < 4) rightParts.push(0)
  for (let index = 0; index < 4; index++) {
    if (!Number.isSafeInteger(leftParts[index]) || !Number.isSafeInteger(rightParts[index])) return null
    if (leftParts[index] < rightParts[index]) return -1
    if (leftParts[index] > rightParts[index]) return 1
  }
  return 0
}

function parseIsoDate(value: unknown): number | null {
  if (typeof value !== 'string') return null
  const match = ISO_DATE_PATTERN.exec(value)
  if (!match) return null

  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  const hour = Number(match[4])
  const minute = Number(match[5])
  const second = Number(match[6])
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return null

  const local = new Date(0)
  local.setUTCFullYear(year, month - 1, day)
  local.setUTCHours(hour, minute, second, Number((match[7] || '').padEnd(3, '0').slice(0, 3)))
  if (local.getUTCFullYear() !== year || local.getUTCMonth() !== month - 1 || local.getUTCDate() !== day ||
      local.getUTCHours() !== hour || local.getUTCMinutes() !== minute || local.getUTCSeconds() !== second) return null

  let offsetMs = 0
  if (match[8] !== 'Z') {
    const offsetHour = Number(match[10])
    const offsetMinute = Number(match[11])
    if (offsetHour > 14 || offsetMinute > 59 || (offsetHour === 14 && offsetMinute !== 0)) return null
    const direction = match[9] === '+' ? 1 : -1
    offsetMs = direction * (offsetHour * 60 + offsetMinute) * 60 * 1000
  }
  const timestamp = local.getTime() - offsetMs
  return Number.isFinite(timestamp) ? timestamp : null
}

function nonJsonValue(): never {
  throw new Error('MANAGED_POLICY_NON_JSON_VALUE')
}

function encodeStrictJson(
  value: unknown,
  omitSignatureValue: boolean,
  path: string[],
  ancestors: Set<object>,
): string {
  if (value === null) return 'null'
  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number') return Number.isFinite(value) ? JSON.stringify(value) : nonJsonValue()
  if (typeof value !== 'object' || isProxy(value)) return nonJsonValue()
  if (ancestors.has(value)) return nonJsonValue()

  ancestors.add(value)
  try {
    const descriptors = Object.getOwnPropertyDescriptors(value)
    const ownKeys = Reflect.ownKeys(value)
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype ||
          ownKeys.some((key) => key !== 'length' &&
            (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length))) {
        return nonJsonValue()
      }
      const items: string[] = []
      for (let index = 0; index < value.length; index++) {
        const descriptor = descriptors[String(index)]
        if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return nonJsonValue()
        items.push(encodeStrictJson(descriptor.value, omitSignatureValue, [...path, String(index)], ancestors))
      }
      return `[${items.join(',')}]`
    }

    if (!isPlainObject(value) || ownKeys.some((key) => typeof key !== 'string')) return nonJsonValue()
    const entries: string[] = []
    for (const key of (ownKeys as string[]).sort()) {
      const descriptor = descriptors[key]
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) return nonJsonValue()
      const encoded = encodeStrictJson(descriptor.value, omitSignatureValue, [...path, key], ancestors)
      if (!(omitSignatureValue && path.length === 1 && path[0] === 'signature' && key === 'value')) {
        entries.push(`${JSON.stringify(key)}:${encoded}`)
      }
    }
    return `{${entries.join(',')}}`
  } finally {
    ancestors.delete(value)
  }
}

function strictCanonicalJson(value: unknown, omitSignatureValue = false): string {
  try {
    return encodeStrictJson(value, omitSignatureValue, [], new Set<object>())
  } catch {
    return nonJsonValue()
  }
}

export function canonicalManagedPolicyPayload(envelope: ManagedPolicyEnvelope): Buffer {
  return Buffer.from(strictCanonicalJson(envelope, true), 'utf8')
}

export function validateManagedPolicyEnvelope(value: unknown, nowMs = Date.now()): string[] {
  const errors = new Set<string>()
  const add = (code: string): void => { errors.add(code) }

  try {
    try {
      const json = strictCanonicalJson(value)
      if (Buffer.byteLength(json, 'utf8') > MAX_ENVELOPE_BYTES) add('MANAGED_POLICY_ENVELOPE_TOO_LARGE')
    } catch {
      add('MANAGED_POLICY_NON_JSON_VALUE')
      return [...errors]
    }

    if (!isPlainObject(value)) {
      add('MANAGED_POLICY_ENVELOPE_INVALID')
      return [...errors]
    }

    const captured = captureManagedPolicyEnvelope(value)
    for (const field of ENVELOPE_FIELDS) {
      if (captured[field] === undefined) add('MANAGED_POLICY_FIELD_MISSING:' + field)
    }
    validateEnvelopeSchema(value, captured, add)

    if (captured.schemaVersion !== 1) add('MANAGED_POLICY_SCHEMA_VERSION_INVALID')
    if (!isBoundedIdentifier(captured.tenantId)) add('MANAGED_POLICY_TENANT_ID_INVALID')
    if (!isBoundedIdentifier(captured.deviceId)) add('MANAGED_POLICY_DEVICE_ID_INVALID')
    if (!Number.isInteger(captured.generation) || (captured.generation as number) < 1 ||
        (captured.generation as number) > 0xffff_ffff) {
      add('MANAGED_POLICY_GENERATION_INVALID')
    }

    const issuedAtMs = parseIsoDate(captured.issuedAt)
    const expiresAtMs = parseIsoDate(captured.expiresAt)
    if (issuedAtMs === null) add('MANAGED_POLICY_ISSUED_AT_INVALID')
    else if (issuedAtMs > nowMs + MAX_CLOCK_SKEW_MS) add('MANAGED_POLICY_ISSUED_AT_IN_FUTURE')
    if (expiresAtMs === null) add('MANAGED_POLICY_EXPIRES_AT_INVALID')
    if (issuedAtMs !== null && expiresAtMs !== null) {
      if (expiresAtMs <= issuedAtMs) add('MANAGED_POLICY_VALIDITY_INVALID')
      if (expiresAtMs <= nowMs) add('MANAGED_POLICY_EXPIRED')
      if (expiresAtMs - issuedAtMs > MAX_VALIDITY_MS) add('MANAGED_POLICY_VALIDITY_TOO_LONG')
    }

    if (typeof captured.minimumAgentVersion !== 'string' ||
        compareManagedAgentVersions(captured.minimumAgentVersion, captured.minimumAgentVersion) === null) {
      add('MANAGED_POLICY_MINIMUM_AGENT_VERSION_INVALID')
    }

    const objectFields = ['agent', 'protection', 'detections', 'responses', 'management'] as const
    for (const field of objectFields) {
      if (!isPlainObject(captured[field])) add(`MANAGED_POLICY_${field.toUpperCase()}_INVALID`)
    }

    if (!isManagedAgentPolicy(captured.agent)) add('MANAGED_POLICY_AGENT_INVALID')
    if (!isManagedResponsesPolicy(captured.responses)) add('MANAGED_POLICY_RESPONSES_INVALID')
    if (!isManagedManagementPolicy(captured.management)) add('MANAGED_POLICY_MANAGEMENT_INVALID')

    if (!isPlainObject(captured.signature)) {
      add('MANAGED_POLICY_SIGNATURE_INVALID')
    } else {
      const algorithm = ownDataValue(captured.signature, 'algorithm')
      const keyId = ownDataValue(captured.signature, 'keyId')
      const signatureValue = ownDataValue(captured.signature, 'value')
      if (algorithm !== 'ed25519' && algorithm !== 'rsa-sha256') {
        add('MANAGED_POLICY_SIGNATURE_ALGORITHM_INVALID')
      }
      if (!isBoundedIdentifier(keyId)) add('MANAGED_POLICY_SIGNATURE_KEY_ID_INVALID')
      if (typeof signatureValue !== 'string' || !signatureValue.length ||
          !BASE64_PATTERN.test(signatureValue)) {
        add('MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
      } else {
        const decoded = Buffer.from(signatureValue, 'base64')
        if (!decoded.length || decoded.toString('base64') !== signatureValue) {
          add('MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
        } else if (decoded.length > MAX_SIGNATURE_BYTES) {
          add('MANAGED_POLICY_SIGNATURE_VALUE_TOO_LARGE')
        }
      }
    }
  } catch {
    add('MANAGED_POLICY_VALIDATION_FAILED')
  }

  return [...errors]
}
