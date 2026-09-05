import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { EDR_CAPABILITY_IDS, EDR_RESPONSE_ACTIONS } from './edr_types'
import { isPackagedRuntime, runtimeResourcesPath } from './runtime'
import type {
  EdrCapabilityId,
  EdrResponse,
  EdrResponseAction,
  EdrRuleFailureMode,
  EdrRuleMode,
  EdrSeverity,
} from './edr_types'

const MAX_RULE_PACK_BYTES = 1024 * 1024
const BUILTIN_RULE_PACK_SHA256 = 'c0c2343843fcce31e059bce5894dfb1f5b27cf1475eb8549165f5aed98660bb0'
const TOP_LEVEL_FIELDS = ['schemaVersion', 'rulePackVersion', 'defaults', 'rules'] as const
const DEFAULT_FIELDS = [
  'policyLifetimeMs', 'ransomwareWindowMs', 'ransomwareDistinctFileThreshold',
  'ransomwareDistinctDirectoryThreshold', 'scriptChainWindowMs', 'archiveExfilWindowMs',
  'lateralMovementWindowMs', 'c2ObservationWindowMs', 'incidentCooldownMs',
  'maxProcessTreeTargets', 'responseDeadlineMs',
] as const
const RULE_FIELDS = [
  'id', 'name', 'version', 'stage', 'severity', 'execution', 'blockSupported', 'defaultMode',
  'defaultResponse', 'defaultFailureMode', 'requiredCapabilities', 'authorizedActions',
  'attackTechniques', 'requiredEvidence',
] as const

export interface EdrRulePackDefaults {
  policyLifetimeMs: number
  ransomwareWindowMs: number
  ransomwareDistinctFileThreshold: number
  ransomwareDistinctDirectoryThreshold: number
  scriptChainWindowMs: number
  archiveExfilWindowMs: number
  lateralMovementWindowMs: number
  c2ObservationWindowMs: number
  incidentCooldownMs: number
  maxProcessTreeTargets: number
  responseDeadlineMs: number
}

export interface EdrRulePackDefinition {
  id: string
  name: string
  version: number
  stage: 'P0' | 'P1'
  severity: EdrSeverity
  execution: 'kernel_inline' | 'broker_correlated'
  blockSupported: boolean
  defaultMode: EdrRuleMode
  defaultResponse: EdrResponse
  defaultFailureMode: EdrRuleFailureMode
  requiredCapabilities: EdrCapabilityId[]
  authorizedActions: EdrResponseAction[]
  attackTechniques: string[]
  requiredEvidence: string[]
}

export interface EdrRulePack {
  schemaVersion: 1
  rulePackVersion: string
  defaults: EdrRulePackDefaults
  rules: EdrRulePackDefinition[]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function assertKnownFields(value: Record<string, unknown>, fields: readonly string[], path: string): void {
  const known = new Set(fields)
  const unknown = Object.keys(value).find((field) => !known.has(field))
  if (unknown) throw new Error(`EDR_RULE_PACK_FIELD_UNKNOWN:${path}.${unknown}`)
}

function boundedInteger(value: unknown, minimum: number, maximum: number): value is number {
  return Number.isSafeInteger(value) && (value as number) >= minimum && (value as number) <= maximum
}

function boundedString(value: unknown, maximum: number, pattern?: RegExp): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= maximum && (!pattern || pattern.test(value))
}

function stringArray(
  value: unknown,
  options: { minimum?: number; maximum?: number; itemMaximum?: number; allowed?: ReadonlySet<string>; pattern?: RegExp } = {},
): value is string[] {
  if (!Array.isArray(value) || value.length < (options.minimum ?? 1) || value.length > (options.maximum ?? 32)) return false
  const unique = new Set<string>()
  for (const item of value) {
    if (!boundedString(item, options.itemMaximum ?? 64, options.pattern) || options.allowed && !options.allowed.has(item) || unique.has(item)) return false
    unique.add(item)
  }
  return true
}

function validateDefaults(value: unknown): EdrRulePackDefaults {
  if (!isRecord(value)) throw new Error('EDR_RULE_PACK_DEFAULT_INVALID')
  assertKnownFields(value, DEFAULT_FIELDS, 'defaults')
  if (DEFAULT_FIELDS.some((field) => value[field] === undefined)) throw new Error('EDR_RULE_PACK_DEFAULT_INVALID')
  const valid =
    boundedInteger(value.policyLifetimeMs, 60_000, 366 * 24 * 60 * 60 * 1000) &&
    boundedInteger(value.ransomwareWindowMs, 1_000, 10 * 60_000) &&
    boundedInteger(value.ransomwareDistinctFileThreshold, 2, 10_000) &&
    boundedInteger(value.ransomwareDistinctDirectoryThreshold, 1, 1_000) &&
    boundedInteger(value.scriptChainWindowMs, 1_000, 60 * 60_000) &&
    boundedInteger(value.archiveExfilWindowMs, 1_000, 24 * 60 * 60_000) &&
    boundedInteger(value.lateralMovementWindowMs, 1_000, 24 * 60 * 60_000) &&
    boundedInteger(value.c2ObservationWindowMs, 1_000, 24 * 60 * 60_000) &&
    boundedInteger(value.incidentCooldownMs, 1_000, 10 * 60_000) &&
    boundedInteger(value.maxProcessTreeTargets, 1, 4096) &&
    boundedInteger(value.responseDeadlineMs, 1_000, 10 * 60_000)
  if (!valid) throw new Error('EDR_RULE_PACK_DEFAULT_INVALID')
  return { ...value } as unknown as EdrRulePackDefaults
}

const SEVERITIES = new Set<string>(['info', 'low', 'medium', 'high', 'critical'])
const MODES = new Set<string>(['disabled', 'audit', 'block'])
const RESPONSES = new Set<string>(['observe', 'alert', 'block_operation', 'quarantine', 'isolate_network'])
const FAILURE_MODES = new Set<string>(['audit', 'fail_closed'])
const CAPABILITIES = new Set<string>(EDR_CAPABILITY_IDS)
const ACTIONS = new Set<string>(EDR_RESPONSE_ACTIONS)
const RULE_ID_PATTERN = /^EDR-[A-Z0-9]+-[0-9]{3}$/
const TECHNIQUE_PATTERN = /^T[0-9]{4}(?:\.[0-9]{3})?$/
const EVIDENCE_PATTERN = /^[a-z][a-z0-9_]{0,63}$/

function validateRule(value: unknown, index: number): EdrRulePackDefinition {
  if (!isRecord(value)) throw new Error(`EDR_RULE_PACK_RULE_INVALID:${index}`)
  assertKnownFields(value, RULE_FIELDS, `rules[${index}]`)
  if (RULE_FIELDS.some((field) => value[field] === undefined)) throw new Error(`EDR_RULE_PACK_RULE_INVALID:${index}`)
  const valid = boundedString(value.id, 32, RULE_ID_PATTERN) && boundedString(value.name, 128) &&
    boundedInteger(value.version, 1, 0xffff) && (value.stage === 'P0' || value.stage === 'P1') &&
    typeof value.severity === 'string' && SEVERITIES.has(value.severity) &&
    (value.execution === 'kernel_inline' || value.execution === 'broker_correlated') &&
    typeof value.blockSupported === 'boolean' && typeof value.defaultMode === 'string' && MODES.has(value.defaultMode) &&
    typeof value.defaultResponse === 'string' && RESPONSES.has(value.defaultResponse) &&
    typeof value.defaultFailureMode === 'string' && FAILURE_MODES.has(value.defaultFailureMode) &&
    stringArray(value.requiredCapabilities, { maximum: 16, allowed: CAPABILITIES }) &&
    stringArray(value.authorizedActions, { minimum: 0, maximum: 8, allowed: ACTIONS }) &&
    stringArray(value.attackTechniques, { maximum: 16, pattern: TECHNIQUE_PATTERN }) &&
    stringArray(value.requiredEvidence, { minimum: 3, maximum: 32, pattern: EVIDENCE_PATTERN })
  if (!valid || value.defaultMode === 'block' && !value.blockSupported) throw new Error(`EDR_RULE_PACK_RULE_INVALID:${index}`)
  if (value.stage === 'P1' && (value.blockSupported || value.defaultMode !== 'audit' || value.defaultResponse !== 'alert' || value.defaultFailureMode !== 'audit')) {
    throw new Error(`EDR_RULE_PACK_RULE_INVALID:${index}`)
  }
  return { ...value } as unknown as EdrRulePackDefinition
}

function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child)
  }
  return value
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const record = value as Record<string, unknown>
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`
}

export function parseEdrRulePack(value: unknown): EdrRulePack {
  if (!isRecord(value)) throw new Error('EDR_RULE_PACK_INVALID')
  assertKnownFields(value, TOP_LEVEL_FIELDS, 'root')
  if (TOP_LEVEL_FIELDS.some((field) => value[field] === undefined) || value.schemaVersion !== 1 ||
      !boundedString(value.rulePackVersion, 32, /^\d+\.\d+\.\d+$/) ||
      !Array.isArray(value.rules) || value.rules.length < 1 || value.rules.length > 256) {
    throw new Error('EDR_RULE_PACK_INVALID')
  }
  const rules = value.rules.map(validateRule)
  const ids = new Set<string>()
  for (const rule of rules) {
    if (ids.has(rule.id)) throw new Error(`EDR_RULE_PACK_RULE_ID_DUPLICATE:${rule.id}`)
    ids.add(rule.id)
  }
  return deepFreeze({
    schemaVersion: 1,
    rulePackVersion: value.rulePackVersion,
    defaults: validateDefaults(value.defaults),
    rules,
  })
}

export function loadEdrRulePackFile(path: string, expectedSha256?: string): EdrRulePack {
  const requested = resolve(path)
  let requestedMetadata
  try {
    requestedMetadata = lstatSync(requested)
  } catch (error: any) {
    if (error?.code === 'ENOENT') throw new Error('EDR_RULE_PACK_NOT_FOUND', { cause: error })
    throw error
  }
  if (requestedMetadata.isSymbolicLink()) throw new Error('EDR_RULE_PACK_FILE_INVALID')
  const resolved = realpathSync(requested)
  const metadata = lstatSync(resolved)
  if (!metadata.isFile()) throw new Error('EDR_RULE_PACK_FILE_INVALID')
  if (metadata.size < 2 || metadata.size > MAX_RULE_PACK_BYTES) throw new Error('EDR_RULE_PACK_SIZE_INVALID')
  const content = readFileSync(resolved)
  let document: unknown
  try {
    document = JSON.parse(content.toString('utf8'))
  } catch (error) {
    throw new Error('EDR_RULE_PACK_JSON_INVALID', { cause: error })
  }
  const digest = createHash('sha256').update(canonicalJson(document), 'utf8').digest('hex')
  if (expectedSha256 && digest !== expectedSha256.toLowerCase()) throw new Error('EDR_RULE_PACK_INTEGRITY_MISMATCH')
  return parseEdrRulePack(document)
}

export function resolveBuiltinEdrRulePackPath(): string {
  const packaged = isPackagedRuntime()
  const candidates = packaged
    ? [join(runtimeResourcesPath(), 'rules', 'edr-rule-pack.v2.json')]
    : [
      process.env.PS_EDR_RULE_PACK_PATH,
      join(process.cwd(), 'rules', 'edr-rule-pack.v2.json'),
      join(process.cwd(), 'src', 'electron', 'rules', 'edr-rule-pack.v2.json'),
      join(__dirname, '..', '..', 'rules', 'edr-rule-pack.v2.json'),
    ].filter((value): value is string => Boolean(value))
  const selected = candidates.find(existsSync)
  if (!selected) throw new Error('EDR_RULE_PACK_NOT_FOUND')
  return selected
}

export function loadBuiltinEdrRulePack(): EdrRulePack {
  return loadEdrRulePackFile(resolveBuiltinEdrRulePackPath(), BUILTIN_RULE_PACK_SHA256)
}
