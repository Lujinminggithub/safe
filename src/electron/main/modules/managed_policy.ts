import { isProxy } from 'node:util/types'

export type ManagedSignatureAlgorithm = 'ed25519' | 'rsa-sha256'

export interface ManagedPolicyEnvelope {
  schemaVersion: 1
  tenantId: string
  deviceId: string
  generation: number
  issuedAt: string
  expiresAt: string
  minimumAgentVersion: string
  agent: Record<string, unknown>
  protection: Record<string, unknown>
  detections: Record<string, unknown>
  responses: Record<string, unknown>
  management: Record<string, unknown>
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
const VERSION_PATTERN = /^[A-Za-z0-9.+-]{1,64}$/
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
        if (!descriptor || !descriptor.enumerable || !('value' in descriptor)) return nonJsonValue()
        items.push(encodeStrictJson(descriptor.value, omitSignatureValue, [...path, String(index)], ancestors))
      }
      return `[${items.join(',')}]`
    }

    if (!isPlainObject(value) || ownKeys.some((key) => typeof key !== 'string')) return nonJsonValue()
    const entries: string[] = []
    for (const key of (ownKeys as string[]).sort()) {
      const descriptor = descriptors[key]
      if (!descriptor?.enumerable || !('value' in descriptor)) return nonJsonValue()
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

    if (value.schemaVersion !== 1) add('MANAGED_POLICY_SCHEMA_VERSION_INVALID')
    if (!isBoundedIdentifier(value.tenantId)) add('MANAGED_POLICY_TENANT_ID_INVALID')
    if (!isBoundedIdentifier(value.deviceId)) add('MANAGED_POLICY_DEVICE_ID_INVALID')
    if (!Number.isInteger(value.generation) || (value.generation as number) < 1 || (value.generation as number) > 0xffff_ffff) {
      add('MANAGED_POLICY_GENERATION_INVALID')
    }

    const issuedAtMs = parseIsoDate(value.issuedAt)
    const expiresAtMs = parseIsoDate(value.expiresAt)
    if (issuedAtMs === null) add('MANAGED_POLICY_ISSUED_AT_INVALID')
    else if (issuedAtMs > nowMs + MAX_CLOCK_SKEW_MS) add('MANAGED_POLICY_ISSUED_AT_IN_FUTURE')
    if (expiresAtMs === null) add('MANAGED_POLICY_EXPIRES_AT_INVALID')
    if (issuedAtMs !== null && expiresAtMs !== null) {
      if (expiresAtMs <= issuedAtMs) add('MANAGED_POLICY_VALIDITY_INVALID')
      if (expiresAtMs <= nowMs) add('MANAGED_POLICY_EXPIRED')
      if (expiresAtMs - issuedAtMs > MAX_VALIDITY_MS) add('MANAGED_POLICY_VALIDITY_TOO_LONG')
    }

    if (typeof value.minimumAgentVersion !== 'string' || !VERSION_PATTERN.test(value.minimumAgentVersion)) {
      add('MANAGED_POLICY_MINIMUM_AGENT_VERSION_INVALID')
    }

    const objectFields = ['agent', 'protection', 'detections', 'responses', 'management'] as const
    for (const field of objectFields) {
      if (!isPlainObject(value[field])) add(`MANAGED_POLICY_${field.toUpperCase()}_INVALID`)
    }

    if (!isPlainObject(value.signature)) {
      add('MANAGED_POLICY_SIGNATURE_INVALID')
    } else {
      if (value.signature.algorithm !== 'ed25519' && value.signature.algorithm !== 'rsa-sha256') {
        add('MANAGED_POLICY_SIGNATURE_ALGORITHM_INVALID')
      }
      if (!isBoundedIdentifier(value.signature.keyId)) add('MANAGED_POLICY_SIGNATURE_KEY_ID_INVALID')
      if (typeof value.signature.value !== 'string' || !value.signature.value.length ||
          !BASE64_PATTERN.test(value.signature.value)) {
        add('MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
      } else {
        const decoded = Buffer.from(value.signature.value, 'base64')
        if (!decoded.length || decoded.toString('base64') !== value.signature.value) {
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
