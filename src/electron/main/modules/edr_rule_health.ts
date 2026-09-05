import type { EdrCapability, EdrPolicy, EdrRuleHealth } from './edr_types'
import type { EdrRuleDefinition } from './edr_rule_catalog'

interface RuleMetrics {
  lastEvaluatedMs: number
  evaluationCount: number
  matchCount: number
  exceptionCount: number
  responseSucceeded: number
  responseFailed: number
}

export class EdrRuleHealthTracker {
  private readonly metrics = new Map<string, RuleMetrics>()

  constructor(private readonly catalog: readonly EdrRuleDefinition[]) {
    for (const rule of catalog) this.metrics.set(rule.id, this.emptyMetrics())
  }

  recordEvaluation(ruleId: string, input: { timestampMs: number; matched: boolean; excepted: boolean }): void {
    const metrics = this.metrics.get(ruleId)
    if (!metrics) return
    metrics.lastEvaluatedMs = Math.max(metrics.lastEvaluatedMs, Math.trunc(input.timestampMs || 0))
    metrics.evaluationCount++
    if (input.matched) metrics.matchCount++
    if (input.excepted) metrics.exceptionCount++
  }

  recordResponse(ruleId: string, succeeded: boolean): void {
    const metrics = this.metrics.get(ruleId)
    if (!metrics) return
    if (succeeded) metrics.responseSucceeded++
    else metrics.responseFailed++
  }

  snapshot(policy: EdrPolicy, capabilities: Array<Pick<EdrCapability, 'id' | 'state'>>, observedAtMs = Date.now()): EdrRuleHealth[] {
    const states = new Map(capabilities.map((item) => [item.id, item.state]))
    const configured = new Map(policy.rules.map((rule) => [rule.id, rule]))
    return this.catalog.map((definition) => {
      const rule = configured.get(definition.id)
      const missing = definition.requiredCapabilities.filter((id) => !states.has(id) || states.get(id) === 'unsupported')
      const degraded = definition.requiredCapabilities.filter((id) => states.get(id) === 'degraded')
      const state: EdrRuleHealth['state'] = !rule?.enabled || rule.mode === 'disabled'
        ? 'disabled'
        : missing.length ? 'unsupported' : degraded.length ? 'degraded' : 'active'
      const details = state === 'disabled' ? 'Rule disabled by signed policy'
        : missing.length ? `Missing capabilities: ${missing.join(',')}`
          : degraded.length ? `Degraded capabilities: ${degraded.join(',')}`
            : 'All required capabilities active'
      return {
        ruleId: definition.id,
        ruleVersion: rule?.version || definition.version,
        state,
        details,
        lastUpdatedMs: observedAtMs,
        ...(this.metrics.get(definition.id) || this.emptyMetrics()),
      }
    })
  }

  private emptyMetrics(): RuleMetrics {
    return { lastEvaluatedMs: 0, evaluationCount: 0, matchCount: 0, exceptionCount: 0, responseSucceeded: 0, responseFailed: 0 }
  }
}
