import type { EdrObservation, EdrObservationType, EdrSeverity } from './edr_types'
import { assertSigmaFieldSupported, SIGMA_WINDOWS_LOGSOURCES, sigmaObservationValues } from './sigma_field_mapping'

type SigmaModifier = 'equals' | 'contains' | 'startswith' | 'endswith'
interface SigmaMatcher { field: string; modifier: SigmaModifier; values: Array<string | number> }
type ConditionNode = { type: 'selector'; name: string } | { type: 'not'; child: ConditionNode } |
  { type: 'and' | 'or'; left: ConditionNode; right: ConditionNode }

export interface ImportedSigmaRule {
  id: string
  sourceId: string
  title: string
  description: string
  author: string
  license: string
  references: string[]
  tags: string[]
  severity: EdrSeverity
  status: 'stable' | 'test' | 'experimental'
  observationType: EdrObservationType
  observationTypes: EdrObservationType[]
  defaultMode: 'audit'
  blockSupported: false
  selectors: Record<string, SigmaMatcher[]>
  condition: ConditionNode
}

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
}

function requiredString(value: unknown, code: string, maximum: number): string {
  if (typeof value !== 'string' || !value.trim() || value.length > maximum) throw new Error(code)
  return value.trim()
}

function stringArray(value: unknown, maximumItems: number, maximumLength: number): string[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || value.length > maximumItems || value.some((item) => typeof item !== 'string' || item.length > maximumLength)) {
    throw new Error('SIGMA_METADATA_INVALID')
  }
  return value.map((item) => item.trim()).filter(Boolean)
}

function parseCondition(source: string, selectors: ReadonlySet<string>): ConditionNode {
  if (source.length > 1024 || source.includes('|')) throw new Error('SIGMA_CONDITION_UNSUPPORTED')
  const tokens: string[] = []
  let offset = 0
  const matcher = /\s*([A-Za-z_][A-Za-z0-9_]*|\(|\))/y
  while (offset < source.length) {
    matcher.lastIndex = offset
    const match = matcher.exec(source)
    if (!match) throw new Error('SIGMA_CONDITION_UNSUPPORTED')
    tokens.push(match[1])
    offset = matcher.lastIndex
  }
  let cursor = 0
  const peek = () => tokens[cursor]?.toLowerCase()
  const primary = (): ConditionNode => {
    const token = tokens[cursor++]
    if (!token) throw new Error('SIGMA_CONDITION_UNSUPPORTED')
    if (token === '(') {
      const value = orExpression()
      if (tokens[cursor++] !== ')') throw new Error('SIGMA_CONDITION_UNSUPPORTED')
      return value
    }
    if (!selectors.has(token) || ['and', 'or', 'not'].includes(token.toLowerCase())) throw new Error('SIGMA_CONDITION_UNSUPPORTED')
    return { type: 'selector', name: token }
  }
  const notExpression = (): ConditionNode => peek() === 'not'
    ? (cursor++, { type: 'not', child: notExpression() })
    : primary()
  const andExpression = (): ConditionNode => {
    let node = notExpression()
    while (peek() === 'and') { cursor++; node = { type: 'and', left: node, right: notExpression() } }
    return node
  }
  const orExpression = (): ConditionNode => {
    let node = andExpression()
    while (peek() === 'or') { cursor++; node = { type: 'or', left: node, right: andExpression() } }
    return node
  }
  const result = orExpression()
  if (cursor !== tokens.length) throw new Error('SIGMA_CONDITION_UNSUPPORTED')
  return result
}

function parseSelector(value: unknown): SigmaMatcher[] {
  const selection = record(value)
  if (!selection || Object.keys(selection).length < 1 || Object.keys(selection).length > 32) throw new Error('SIGMA_SELECTION_INVALID')
  return Object.entries(selection).map(([rawField, rawValue]) => {
    const parts = rawField.split('|')
    if (parts.length > 2) throw new Error(`SIGMA_MODIFIER_UNSUPPORTED:${rawField}`)
    const field = parts[0]
    assertSigmaFieldSupported(field)
    const modifier = (parts[1]?.toLowerCase() || 'equals') as SigmaModifier
    if (!['equals', 'contains', 'startswith', 'endswith'].includes(modifier)) throw new Error(`SIGMA_MODIFIER_UNSUPPORTED:${rawField}`)
    const values = Array.isArray(rawValue) ? rawValue : [rawValue]
    if (values.length < 1 || values.length > 64 || values.some((item) =>
      !['string', 'number'].includes(typeof item) || typeof item === 'string' && item.length > 2048 ||
      typeof item === 'number' && !Number.isFinite(item))) throw new Error('SIGMA_SELECTION_INVALID')
    return { field, modifier, values: values as Array<string | number> }
  })
}

function severity(level: unknown): EdrSeverity {
  return ({ informational: 'info', low: 'low', medium: 'medium', high: 'high', critical: 'critical' } as Record<string, EdrSeverity>)[String(level)] || 'medium'
}

export function importSigmaRule(value: unknown): ImportedSigmaRule {
  const rule = record(value)
  const logsource = record(rule?.logsource)
  const detection = record(rule?.detection)
  if (!rule || !logsource || !detection || logsource.product !== 'windows' ||
      typeof logsource.category !== 'string' || !SIGMA_WINDOWS_LOGSOURCES[logsource.category]) {
    throw new Error('SIGMA_LOGSOURCE_UNSUPPORTED')
  }
  const sourceId = requiredString(rule.id, 'SIGMA_ID_INVALID', 64)
  if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(sourceId)) throw new Error('SIGMA_ID_INVALID')
  const conditionSource = requiredString(detection.condition, 'SIGMA_CONDITION_UNSUPPORTED', 1024)
  const selectors: Record<string, SigmaMatcher[]> = {}
  for (const [name, selection] of Object.entries(detection)) {
    if (name === 'condition') continue
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(name) || Object.keys(selectors).length >= 128) throw new Error('SIGMA_SELECTION_INVALID')
    selectors[name] = parseSelector(selection)
  }
  const selectorNames = new Set(Object.keys(selectors))
  const status = ['stable', 'test', 'experimental'].includes(String(rule.status)) ? rule.status as ImportedSigmaRule['status'] : 'experimental'
  const observationTypes = [...SIGMA_WINDOWS_LOGSOURCES[logsource.category]]
  return Object.freeze({
    id: `SIGMA-${sourceId.toLowerCase()}`,
    sourceId: sourceId.toLowerCase(),
    title: requiredString(rule.title, 'SIGMA_TITLE_INVALID', 256),
    description: typeof rule.description === 'string' ? rule.description.slice(0, 2048) : '',
    author: requiredString(rule.author, 'SIGMA_AUTHOR_REQUIRED', 512),
    license: requiredString(rule.license, 'SIGMA_LICENSE_REQUIRED', 128),
    references: stringArray(rule.references, 32, 2048),
    tags: stringArray(rule.tags, 64, 128),
    severity: severity(rule.level),
    status,
    observationType: observationTypes[0],
    observationTypes,
    defaultMode: 'audit',
    blockSupported: false,
    selectors,
    condition: parseCondition(conditionSource, selectorNames),
  })
}

export function importSigmaRulePack(value: unknown): ImportedSigmaRule[] {
  const pack = record(value)
  if (!pack || Object.keys(pack).some((field) => !['schemaVersion', 'rules'].includes(field)) ||
      pack.schemaVersion !== 1 || !Array.isArray(pack.rules) || pack.rules.length < 1 || pack.rules.length > 256) {
    throw new Error('SIGMA_RULE_PACK_INVALID')
  }
  const ids = new Set<string>()
  return Object.freeze(pack.rules.map((item) => {
    const rule = importSigmaRule(item)
    if (ids.has(rule.id)) throw new Error(`SIGMA_RULE_ID_DUPLICATE:${rule.sourceId}`)
    ids.add(rule.id)
    return rule
  })) as unknown as ImportedSigmaRule[]
}

function matchesValue(actual: unknown, expected: string | number, modifier: SigmaModifier): boolean {
  if (typeof expected === 'number') return Number(actual) === expected
  const candidate = String(actual).toLowerCase()
  const pattern = expected.toLowerCase()
  if (modifier === 'contains') return candidate.includes(pattern)
  if (modifier === 'startswith') return candidate.startsWith(pattern)
  if (modifier === 'endswith') return candidate.endsWith(pattern)
  return candidate === pattern
}

function evaluateCondition(node: ConditionNode, selectors: Record<string, boolean>): boolean {
  if (node.type === 'selector') return selectors[node.name] === true
  if (node.type === 'not') return !evaluateCondition(node.child, selectors)
  return node.type === 'and'
    ? evaluateCondition(node.left, selectors) && evaluateCondition(node.right, selectors)
    : evaluateCondition(node.left, selectors) || evaluateCondition(node.right, selectors)
}

export function evaluateSigmaRule(rule: ImportedSigmaRule, observation: EdrObservation): boolean {
  if (!rule.observationTypes.includes(observation.type)) return false
  const matches: Record<string, boolean> = {}
  for (const [name, matchers] of Object.entries(rule.selectors)) {
    matches[name] = matchers.every((matcher) => {
      const actual = sigmaObservationValues(observation, matcher.field)
      return actual.some((candidate) => matcher.values.some((expected) => matchesValue(candidate, expected, matcher.modifier)))
    })
  }
  return evaluateCondition(rule.condition, matches)
}
