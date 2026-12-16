import { EDR_SCHEMA_VERSION, type EdrBoundedValue, type EdrCapability, type EdrCapabilityId, type EdrFinding, type EdrIncident, type EdrObservation, type EdrPolicy, type EdrResponseAction, type EdrResponseRecord, type EdrResponseRequest } from './edr_types'
import { EdrResponseStore } from './edr_response_store'

export interface EdrResponseDependencies {
  store: EdrResponseStore
  getPolicy: () => Pick<EdrPolicy, 'policyGeneration' | 'rules' | 'responseAuthorizations' | 'managementEndpoints'>
  getIncident: (id: string) => EdrIncident | undefined
  getFinding: (id: string) => EdrFinding | undefined
  getCapabilities: () => Array<Pick<EdrCapability, 'id' | 'state'>>
  execute: (record: EdrResponseRecord, signal: AbortSignal) => Promise<Record<string, unknown>>
  audit: (observation: EdrObservation) => void
  sleep?: (milliseconds: number) => Promise<void>
  maxAttempts?: number
  deadlineMs?: number
}

const CAPABILITIES: Partial<Record<EdrResponseAction, EdrCapabilityId>> = {
  suspend_process_tree: 'process_response',
  terminate_process_tree: 'process_response',
  isolate_network: 'network_isolation',
  release_network: 'network_isolation',
  quarantine_file: 'file_quarantine',
  rollback_persistence: 'persistence_recovery',
}

export class EdrResponseCoordinator {
  private readonly inFlight = new Map<string, Promise<EdrResponseRecord>>()
  private readonly maxAttempts: number
  private readonly deadlineMs: number
  private readonly sleep: (milliseconds: number) => Promise<void>

  constructor(private readonly dependencies: EdrResponseDependencies) {
    this.maxAttempts = Math.max(1, Math.min(3, dependencies.maxAttempts || 3))
    this.deadlineMs = Math.max(100, Math.min(30_000, dependencies.deadlineMs || 30_000))
    this.sleep = dependencies.sleep || ((milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds)))
  }

  async run(request: EdrResponseRequest): Promise<EdrResponseRecord> {
    const pending = this.inFlight.get(request.responseId)
    if (pending) return pending
    const operation = this.runOnce(request)
    this.inFlight.set(request.responseId, operation)
    try { return await operation } finally { this.inFlight.delete(request.responseId) }
  }

  private async runOnce(request: EdrResponseRequest): Promise<EdrResponseRecord> {
    const existing = this.latest(request.responseId)
    if (existing && ['succeeded', 'failed', 'recovered'].includes(existing.state)) return existing
    if (existing) return this.fail(existing, 'EDR_RESPONSE_RESTART_REVALIDATION_REQUIRED')

    let record = this.record(request, 'requested', 0)
    this.dependencies.store.appendTransition(record)
    const rejection = this.validate(request)
    if (rejection) return this.fail(record, rejection)

    record = { ...record, state: 'authorized', updatedAtMs: Date.now() }
    this.dependencies.store.appendTransition(record)
    record = { ...record, state: 'executing', updatedAtMs: Date.now() }
    this.dependencies.store.appendTransition(record)

    let lastError = 'EDR_RESPONSE_EXECUTION_FAILED'
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      record = { ...record, state: 'executing', attempts: attempt, updatedAtMs: Date.now() }
      this.dependencies.store.appendTransition(record)
      try {
        const result = await this.withDeadline(record)
        const succeeded: EdrResponseRecord = {
          ...record,
          state: 'succeeded',
          updatedAtMs: Date.now(),
          result: this.boundRecord(result),
          errorCode: '',
        }
        this.dependencies.store.appendTransition(succeeded)
        this.audit(succeeded)
        return succeeded
      } catch (error: any) {
        lastError = String(error?.code || error?.message || error).slice(0, 256)
        // A deadline does not prove the native operation stopped. Retrying can overlap destructive side effects.
        if (lastError === 'EDR_RESPONSE_TIMEOUT') return this.fail(record, lastError)
        if (attempt < this.maxAttempts) await this.sleep(Math.min(2000, 100 * (2 ** (attempt - 1))))
      }
    }
    return this.fail(record, lastError)
  }

  private validate(request: EdrResponseRequest): string {
    if (request?.schemaVersion !== EDR_SCHEMA_VERSION || !request.responseId || !request.incidentId || !request.findingId) return 'EDR_RESPONSE_REQUEST_INVALID'
    if (!['signed_policy', 'rule_engine', 'recovery'].includes(request.requestedBy)) return 'EDR_RESPONSE_SOURCE_UNTRUSTED'
    const policy = this.dependencies.getPolicy()
    if (request.policyGeneration !== policy.policyGeneration) return 'EDR_POLICY_GENERATION_MISMATCH'
    const finding = this.dependencies.getFinding(request.findingId)
    const incident = this.dependencies.getIncident(request.incidentId)
    if (!finding) return 'EDR_FINDING_NOT_FOUND'
    if (!incident || incident.status === 'closed' || !incident.findingIds.includes(finding.id)) return 'EDR_INCIDENT_INVALID'
    if (request.target.selfProtected === true) return 'EDR_RESPONSE_SELF_PROTECTED'
    if (typeof request.target.pid === 'number' && typeof request.target.createTimeMs === 'number' &&
        finding.processKey !== `${Math.trunc(request.target.pid)}:${Math.trunc(request.target.createTimeMs)}`) return 'EDR_PROCESS_INSTANCE_MISMATCH'
    if (!this.policyAuthorizes(policy, finding, request)) return 'EDR_RESPONSE_ACTION_NOT_AUTHORIZED'
    if (!this.actionAllowed(request.action, request.requestedBy)) return 'EDR_RESPONSE_ACTION_NOT_ALLOWED'
    const capabilityId = CAPABILITIES[request.action]
    if (capabilityId && !this.dependencies.getCapabilities().some((item) => item.id === capabilityId && item.state === 'active')) return 'EDR_RESPONSE_CAPABILITY_UNAVAILABLE'
    if (request.action === 'isolate_network') {
      const authorization = policy.responseAuthorizations.find((item) => item.ruleId === finding.ruleId)
      if (authorization?.requireManagementBypass && (!policy.managementEndpoints.length ||
          Number(request.target.managementEndpointCount || 0) !== policy.managementEndpoints.length)) return 'EDR_MANAGEMENT_BYPASS_REQUIRED'
    }
    return ''
  }

  private policyAuthorizes(
    policy: Pick<EdrPolicy, 'rules' | 'responseAuthorizations'>,
    finding: EdrFinding,
    request: EdrResponseRequest,
  ): boolean {
    const rule = policy.rules.find((item) => item.id === finding.ruleId)
    const authorization = policy.responseAuthorizations.find((item) => item.ruleId === finding.ruleId)
    if (!rule?.enabled || rule.mode !== 'block' || !authorization) return false
    if (!rule.authorizedActions.includes(request.action) || !authorization.actions.includes(request.action)) return false
    const processTargetCount = Number(request.target.processTargetCount || 1)
    return Number.isInteger(processTargetCount) && processTargetCount >= 1 && processTargetCount <= authorization.maxProcessTreeTargets
  }

  private actionAllowed(action: EdrResponseAction, source: EdrResponseRequest['requestedBy']): boolean {
    if (action === 'release_network') return source === 'recovery'
    return source === 'signed_policy' || source === 'rule_engine'
  }

  private async withDeadline(record: EdrResponseRecord): Promise<Record<string, unknown>> {
    const controller = new AbortController()
    let timer: NodeJS.Timeout | null = null
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort()
        reject(new Error('EDR_RESPONSE_TIMEOUT'))
      }, this.deadlineMs)
      timer.unref?.()
    })
    try {
      return await Promise.race([this.dependencies.execute(record, controller.signal), timeout])
    } finally {
      if (timer) clearTimeout(timer)
    }
  }

  private fail(record: EdrResponseRecord, errorCode: string): EdrResponseRecord {
    const failed: EdrResponseRecord = { ...record, state: 'failed', updatedAtMs: Date.now(), errorCode: errorCode.slice(0, 256) }
    this.dependencies.store.appendTransition(failed)
    this.audit(failed)
    return failed
  }

  private audit(record: EdrResponseRecord): void {
    this.dependencies.audit({
      schemaVersion: EDR_SCHEMA_VERSION,
      type: 'response_action',
      timestampMs: record.updatedAtMs,
      processKey: typeof record.target.processKey === 'string' ? record.target.processKey : undefined,
      pid: typeof record.target.pid === 'number' ? record.target.pid : 0,
      action: record.state,
      target: record.responseId,
      details: { incidentId: record.incidentId, findingId: record.findingId, responseAction: record.action, attempts: record.attempts, errorCode: record.errorCode },
    })
  }

  private record(request: EdrResponseRequest, state: EdrResponseRecord['state'], attempts: number): EdrResponseRecord {
    return {
      schemaVersion: EDR_SCHEMA_VERSION,
      responseId: request.responseId,
      incidentId: request.incidentId,
      findingId: request.findingId,
      action: request.action,
      state,
      policyGeneration: request.policyGeneration,
      requestedAtMs: request.requestedAtMs,
      updatedAtMs: Date.now(),
      attempts,
      errorCode: '',
      target: this.boundRecord(request.target),
      result: {},
    }
  }

  private latest(responseId: string): EdrResponseRecord | undefined {
    return this.dependencies.store.listTransitions().filter((item) => item.responseId === responseId).at(-1)
  }

  private boundRecord(value: Record<string, unknown>): Record<string, EdrBoundedValue> {
    const result: Record<string, EdrBoundedValue> = {}
    for (const [key, item] of Object.entries(value).slice(0, 64)) {
      if (typeof item === 'string') result[key.slice(0, 128)] = item.slice(0, key === 'processTargetsJson' ? 16_384 : 2048)
      else if (typeof item === 'number' && Number.isFinite(item)) result[key.slice(0, 128)] = item
      else if (typeof item === 'boolean') result[key.slice(0, 128)] = item
    }
    return result
  }
}
