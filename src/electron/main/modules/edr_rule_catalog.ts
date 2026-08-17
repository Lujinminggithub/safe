import { loadBuiltinEdrRulePack } from './edr_rule_pack'
import type { EdrRulePackDefinition } from './edr_rule_pack'

export type EdrRuleDefinition = EdrRulePackDefinition

export const EDR_RULE_PACK = loadBuiltinEdrRulePack()
export const EDR_RULE_CATALOG: readonly EdrRuleDefinition[] = EDR_RULE_PACK.rules
export const EDR_RULE_BY_ID = new Map(EDR_RULE_CATALOG.map((rule) => [rule.id, rule]))
