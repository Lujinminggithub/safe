import type { CommunityRuleKind } from './community_rule_store'

export interface CommunityRuleActivationRequest {
  kind: CommunityRuleKind
  stageName: string
}

const KINDS = new Set<CommunityRuleKind>(['yara-x', 'sigma', 'reputation'])
const FIELDS = new Set(['kind', 'stageName'])

export function parseCommunityRuleActivationRequest(value: unknown): CommunityRuleActivationRequest {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('COMMUNITY_RULE_ACTIVATION_INVALID')
  const input = value as Record<string, unknown>
  if (Object.keys(input).some((field) => !FIELDS.has(field)) || typeof input.kind !== 'string' ||
      !KINDS.has(input.kind as CommunityRuleKind) || typeof input.stageName !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(input.stageName)) {
    throw new Error('COMMUNITY_RULE_ACTIVATION_INVALID')
  }
  return { kind: input.kind as CommunityRuleKind, stageName: input.stageName }
}
