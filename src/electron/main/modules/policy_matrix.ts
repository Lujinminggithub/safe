import type { ProcessIdentity } from './process_identity'

export type UnifiedPolicyAction = 'allow' | 'audit' | 'block' | 'quarantine'
export type UnifiedPolicyChannel =
  | 'local' | 'vmware' | 'network_share' | 'removable'
  | 'im' | 'cloud_drive'
  | 'network' | 'usb' | 'print' | 'clipboard' | 'screenshot' | 'registry'

export interface PolicySubjectSelector {
  userSids?: string[]
  userNames?: string[]
  groupSids?: string[]
  groupNames?: string[]
  sessionIds?: number[]
  processNames?: string[]
  publishers?: string[]
  processHashes?: string[]
  integrityLevels?: string[]
  signatureTrusted?: boolean
}

export interface UnifiedPolicyRule {
  id: string
  name: string
  enabled: boolean
  priority: number
  subjects: PolicySubjectSelector
  channels: UnifiedPolicyChannel[]
  directions: Array<'local' | 'inbound' | 'outbound'>
  classifications: string[]
  minimumClassificationLevel?: number
  action: UnifiedPolicyAction
}

export interface UnifiedPolicyContext {
  channel: string
  direction?: string
  classification?: { label: string; level: number } | null
  identity?: ProcessIdentity
  processName?: string
}

export interface UnifiedPolicyDecision {
  action: UnifiedPolicyAction
  ruleId?: string
  ruleName?: string
  explanation: string
}

function values(value: unknown, limit = 256): string[] {
  return Array.isArray(value)
    ? value.map((item) => String(item).trim()).filter(Boolean).slice(0, limit)
    : []
}

function lowerSet(items: string[]): Set<string> {
  return new Set(items.map((item) => item.toLowerCase()))
}

export function normalizeUnifiedPolicyRules(value: unknown): UnifiedPolicyRule[] {
  if (!Array.isArray(value)) return []
  return value.slice(0, 256).map((raw: any, index) => ({
    id: String(raw?.id || `rule-${index + 1}`).trim().slice(0, 64),
    name: String(raw?.name || raw?.id || `Rule ${index + 1}`).trim().slice(0, 128),
    enabled: raw?.enabled !== false,
    priority: Math.min(Math.max(Number(raw?.priority) || 0, -100000), 100000),
    subjects: {
      userSids: values(raw?.subjects?.userSids),
      userNames: values(raw?.subjects?.userNames),
      groupSids: values(raw?.subjects?.groupSids),
      groupNames: values(raw?.subjects?.groupNames),
      sessionIds: Array.isArray(raw?.subjects?.sessionIds)
        ? raw.subjects.sessionIds.map(Number).filter(Number.isInteger).slice(0, 256)
        : [],
      processNames: values(raw?.subjects?.processNames),
      publishers: values(raw?.subjects?.publishers),
      processHashes: values(raw?.subjects?.processHashes).map((item) => item.toLowerCase()),
      integrityLevels: values(raw?.subjects?.integrityLevels),
      signatureTrusted: typeof raw?.subjects?.signatureTrusted === 'boolean'
        ? raw.subjects.signatureTrusted
        : undefined,
    },
    channels: values(raw?.channels) as UnifiedPolicyChannel[],
    directions: values(raw?.directions) as UnifiedPolicyRule['directions'],
    classifications: values(raw?.classifications),
    minimumClassificationLevel: Number.isFinite(Number(raw?.minimumClassificationLevel))
      ? Math.min(Math.max(Number(raw.minimumClassificationLevel), 0), 10)
      : undefined,
    action: ['allow', 'audit', 'block', 'quarantine'].includes(raw?.action)
      ? raw.action
      : 'audit',
  })).sort((left, right) => right.priority - left.priority || left.id.localeCompare(right.id))
}

export function validateUnifiedPolicyRules(value: unknown): string[] {
  const errors: string[] = []
  if (value !== undefined && !Array.isArray(value)) return ['unifiedRules must be an array']
  const rawRules = Array.isArray(value) ? value : []
  if (rawRules.length > 256) errors.push('Unified policy supports at most 256 rules')
  rawRules.slice(0, 256).forEach((raw: any, index) => {
    const id = typeof raw?.id === 'string' && raw.id.trim() ? raw.id.trim() : `rule-${index + 1}`
    if (typeof raw?.id !== 'string' || !raw.id.trim()) errors.push(`Unified policy rule ${index + 1} requires an id`)
    if (!['allow', 'audit', 'block', 'quarantine'].includes(raw?.action)) errors.push(`Invalid action in ${id}`)
    if (raw?.priority !== undefined && !Number.isFinite(Number(raw.priority))) errors.push(`Invalid priority in ${id}`)
  })
  const rules = normalizeUnifiedPolicyRules(rawRules)
  const ids = new Set<string>()
  const channels = new Set(['local', 'vmware', 'network_share', 'removable', 'im', 'cloud_drive', 'network', 'usb', 'print', 'clipboard', 'screenshot', 'registry'])
  const directions = new Set(['local', 'inbound', 'outbound'])
  rules.forEach((rule) => {
    if (ids.has(rule.id.toLowerCase())) errors.push(`Duplicate unified policy rule id: ${rule.id}`)
    ids.add(rule.id.toLowerCase())
    for (const channel of rule.channels) if (!channels.has(channel)) errors.push(`Invalid channel in ${rule.id}: ${channel}`)
    for (const direction of rule.directions) if (!directions.has(direction)) errors.push(`Invalid direction in ${rule.id}: ${direction}`)
    for (const hash of rule.subjects.processHashes || []) {
      if (!/^[a-f0-9]{64}$/.test(hash)) errors.push(`Invalid process SHA-256 in ${rule.id}`)
    }
  })
  return errors
}

function selectorMatches(rule: UnifiedPolicyRule, context: UnifiedPolicyContext): boolean {
  const subject = rule.subjects
  const identity = context.identity
  const processName = (identity?.processName || context.processName || '').toLowerCase()
  const match = (configured: string[] | undefined, actual: string | undefined) => {
    if (!configured?.length) return true
    return !!actual && lowerSet(configured).has(actual.toLowerCase())
  }
  if (!match(subject.userSids, identity?.userSid)) return false
  if (!match(subject.userNames, identity?.userName)) return false
  if (subject.groupSids?.length) {
    const actualGroups = lowerSet(identity?.groupSids || [])
    if (!subject.groupSids.some((sid) => actualGroups.has(sid.toLowerCase()))) return false
  }
  if (subject.groupNames?.length) {
    const actualGroups = lowerSet(identity?.groupNames || [])
    if (!subject.groupNames.some((name) => actualGroups.has(name.toLowerCase()))) return false
  }
  if (subject.sessionIds?.length &&
      (identity?.sessionId === undefined || !subject.sessionIds.includes(identity.sessionId))) return false
  if (!match(subject.processNames, processName)) return false
  if (!match(subject.publishers, identity?.publisher)) return false
  if (!match(subject.processHashes, identity?.sha256)) return false
  if (!match(subject.integrityLevels, identity?.integrityLevel)) return false
  if (subject.signatureTrusted !== undefined && identity?.signatureTrusted !== subject.signatureTrusted) return false
  return true
}

export function evaluateUnifiedPolicy(rulesValue: unknown, context: UnifiedPolicyContext,
  fallback: UnifiedPolicyAction): UnifiedPolicyDecision {
  const rules = normalizeUnifiedPolicyRules(rulesValue)
  for (const rule of rules) {
    if (!rule.enabled) continue
    if (rule.channels.length && !lowerSet(rule.channels).has(context.channel.toLowerCase())) continue
    if (rule.directions.length && !lowerSet(rule.directions).has(String(context.direction || '').toLowerCase())) continue
    const classification = context.classification
    if (rule.classifications.length &&
        (!classification || !lowerSet(rule.classifications).has(classification.label.toLowerCase()))) continue
    if (rule.minimumClassificationLevel !== undefined &&
        (!classification || classification.level < rule.minimumClassificationLevel)) continue
    if (!selectorMatches(rule, context)) continue
    return {
      action: rule.action,
      ruleId: rule.id,
      ruleName: rule.name,
      explanation: `rule:${rule.id};priority:${rule.priority};channel:${context.channel};direction:${context.direction || 'unknown'}`,
    }
  }
  return { action: fallback, explanation: `default:${fallback}` }
}
