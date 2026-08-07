import { createHash } from 'node:crypto'
import { win32 } from 'node:path'
import { EDR_SCHEMA_VERSION, type EdrBoundedValue, type EdrFinding, type EdrIncident, type EdrPolicy, type EdrProcessNode, type EdrResponseAction, type EdrResponseRecord, type EdrResponseRequest } from './edr_types'
import { EdrResponseCoordinator } from './edr_response_coordinator'

export interface EdrFrozenProcessTarget extends Pick<EdrProcessNode, 'pid' | 'createTimeMs' | 'processKey' | 'processName' | 'imagePath'> {}

interface EdrResponseAdapterDependencies {
  coordinator: EdrResponseCoordinator
  getPolicy: () => EdrPolicy
  getIncidents: () => EdrIncident[]
  getProcessTreeTargets: (processKey: string, maxTargets: number) => EdrFrozenProcessTarget[]
  onResponse?: (record: EdrResponseRecord, finding: EdrFinding) => void
}

const ACTION_ORDER: EdrResponseAction[] = [
  'suspend_process_tree',
  'terminate_process_tree',
  'quarantine_file',
  'rollback_persistence',
  'isolate_network',
]
const RANSOMWARE_ACTION_ORDER: EdrResponseAction[] = [
  'suspend_process_tree',
  'quarantine_file',
  'isolate_network',
]
const SELF_PROTECTED_IMAGES = new Set(['personalsafer.exe', 'personalsaferbroker.exe'])

export class EdrResponseAdapter {
  constructor(private readonly dependencies: EdrResponseAdapterDependencies) {}

  async handleFindings(findings: EdrFinding[]): Promise<EdrResponseRecord[]> {
    const records: EdrResponseRecord[] = []
    for (const finding of findings) records.push(...await this.handleFinding(finding))
    return records
  }

  private async handleFinding(finding: EdrFinding): Promise<EdrResponseRecord[]> {
    if (finding.mode !== 'block' || !finding.processKey || finding.policyGeneration <= 0) return []
    const policy = this.dependencies.getPolicy()
    if (finding.policyGeneration !== policy.policyGeneration) return []
    const rule = policy.rules.find((item) => item.id === finding.ruleId)
    const authorization = policy.responseAuthorizations.find((item) => item.ruleId === finding.ruleId)
    const incident = this.dependencies.getIncidents().find((item) =>
      item.status !== 'closed' && item.findingIds.includes(finding.id))
    if (!rule?.enabled || rule.mode !== 'block' || !authorization || !incident) return []

    const targets = this.dependencies.getProcessTreeTargets(finding.processKey, authorization.maxProcessTreeTargets)
    if (!targets.length || this.selfProtected(targets)) return []
    const actions = (finding.ruleId === 'EDR-RANSOM-001' ? RANSOMWARE_ACTION_ORDER : ACTION_ORDER)
      .filter((action) => rule.authorizedActions.includes(action) && authorization.actions.includes(action))
      .filter((action) => action !== 'isolate_network' || policy.managementEndpoints.length > 0)
      .filter((action) => action !== 'rollback_persistence' || finding.evidence.rollbackSupported === true)
    const records: EdrResponseRecord[] = []
    for (const action of actions) {
      const request = this.request(policy, incident, finding, targets, action)
      const alreadyAttached = incident.responseIds.includes(request.responseId)
      const record = await this.dependencies.coordinator.run(request)
      records.push(record)
      if (!alreadyAttached) {
        incident.responseIds.push(record.responseId)
        this.dependencies.onResponse?.(record, finding)
      }
    }
    return records
  }

  private request(
    policy: EdrPolicy,
    incident: EdrIncident,
    finding: EdrFinding,
    targets: EdrFrozenProcessTarget[],
    action: EdrResponseAction,
  ): EdrResponseRequest {
    const processTargets = targets.map(({ pid, createTimeMs }) => ({ pid, createTimeMs }))
    const processTargetsJson = JSON.stringify(processTargets)
    const root = targets.find((item) => item.processKey === finding.processKey) || targets[0]
    const evidencePayloadPath = typeof finding.evidence.payloadPath === 'string' ? finding.evidence.payloadPath : ''
    const sourcePath = evidencePayloadPath || finding.target
    const target: Record<string, EdrBoundedValue> = {
      processKey: root.processKey,
      pid: root.pid,
      createTimeMs: root.createTimeMs,
      processTargetCount: processTargets.length,
      processTargetsJson,
      processTargetsSha256: createHash('sha256').update(processTargetsJson, 'utf8').digest('hex'),
      managementEndpointCount: policy.managementEndpoints.length,
      sourcePath: sourcePath.slice(0, 2048),
      targetDomain: finding.target.slice(0, 2048),
      selfProtected: false,
    }
    for (const [key, value] of Object.entries(finding.evidence).slice(0, 32)) {
      if (typeof value === 'string') target[`evidence_${key}`.slice(0, 128)] = value.slice(0, 2048)
      else if (typeof value === 'number' && Number.isFinite(value)) target[`evidence_${key}`.slice(0, 128)] = value
      else if (typeof value === 'boolean') target[`evidence_${key}`.slice(0, 128)] = value
    }
    return {
      schemaVersion: EDR_SCHEMA_VERSION,
      responseId: this.responseId(finding.id, action),
      incidentId: incident.id,
      findingId: finding.id,
      action,
      policyGeneration: finding.policyGeneration,
      requestedAtMs: finding.timestampMs,
      requestedBy: 'rule_engine',
      target,
    }
  }

  private responseId(findingId: string, action: EdrResponseAction): string {
    const digest = createHash('sha256').update(`${findingId}\0${action}`, 'utf8').digest('hex').slice(0, 48)
    return `rule-${digest}-${action}`
  }

  private selfProtected(targets: EdrFrozenProcessTarget[]): boolean {
    return targets.some((target) => SELF_PROTECTED_IMAGES.has(win32.basename(target.imagePath || target.processName).toLowerCase()))
  }
}
