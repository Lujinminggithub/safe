import { normalizeRegistryTarget, type NormalizedRegistryTarget } from '../edr_registry_normalizer'
import type { EdrObservation, EdrProcessNode } from '../edr_types'

export interface EdrPersistenceRuleMatch {
  ruleId: 'EDR-PERSIST-001' | 'EDR-PERSIST-002' | 'EDR-PERSIST-003' | 'EDR-DEF-001' | 'EDR-DRV-001'
  target: string
  evidence: Record<string, unknown>
}

interface PayloadIdentity {
  signatureTrusted?: boolean
  catalogTrusted?: boolean
  publisher?: string
  sha256?: string
  vulnerable?: boolean
  signatureStatus?: string
}

function detailsObject(value: unknown): Record<string, any> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {}
}

function userWritable(value: string): boolean {
  const path = String(value || '').replace(/\//g, '\\').toLowerCase()
  return /\\users\\[^\\]+\\(?:appdata|downloads|desktop|temp)(?:\\|$)/.test(path) ||
    path.startsWith('c:\\windows\\temp\\') || path.startsWith('c:\\programdata\\')
}

function registryValueName(observation: EdrObservation): string {
  if (typeof observation.details?.registryValueName === 'string') return observation.details.registryValueName
  const record = Array.isArray(observation.details?.records)
    ? observation.details.records.find((item: any) => item?.kind === 'registry_value_name') as any : undefined
  return typeof record?.value === 'string' ? record.value : ''
}

function registryPayload(observation: EdrObservation): string {
  return typeof observation.details?.registryData === 'string' ? observation.details.registryData : ''
}

function isBoundInstallerTransaction(
  observation: EdrObservation,
  target: NormalizedRegistryTarget,
  payload: PayloadIdentity,
): boolean {
  const transaction = detailsObject(observation.details?.installerTransaction)
  const hash = String(payload.sha256 || '').toLowerCase()
  return transaction.signatureVerified === true && transaction.policyGeneration === Number(observation.details?.policyGeneration || 1) &&
    Number(transaction.expiresAtMs) >= observation.timestampMs &&
    Number(transaction.expiresAtMs) - observation.timestampMs <= 15 * 60_000 &&
    String(transaction.targetCanonicalKey || '').toLowerCase() === target.canonicalKey &&
    /^[a-f0-9]{64}$/.test(hash) && String(transaction.payloadSha256 || '').toLowerCase() === hash
}

function suspiciousPayload(path: string, identity: PayloadIdentity): boolean {
  return identity.vulnerable === true || identity.signatureTrusted !== true || identity.catalogTrusted === false || userWritable(path)
}

export function inspectPersistenceObservation(
  observation: EdrObservation,
  actor?: EdrProcessNode,
): EdrPersistenceRuleMatch[] {
  if (observation.type === 'image_load') {
    const image = Array.isArray(observation.details?.records)
      ? detailsObject(observation.details.records.find((item: any) => item?.kind === 'image_load'))
      : observation.details || {}
    const identity = detailsObject(observation.details?.imageIdentity) as PayloadIdentity
    if (image.systemModeImage === true &&
        (Number(image.signatureLevel || 0) === 0 || identity.signatureTrusted === false ||
         identity.catalogTrusted === false || identity.vulnerable === true || userWritable(observation.path || ''))) {
      return [{ ruleId: 'EDR-DRV-001', target: observation.path || observation.target || '', evidence: {
        imagePath: observation.path || '', signatureLevel: Number(image.signatureLevel || 0),
        signatureType: Number(image.signatureType || 0), signatureTrusted: identity.signatureTrusted ?? null,
        catalogTrusted: identity.catalogTrusted ?? null, vulnerableHash: identity.vulnerable === true,
        sha256: identity.sha256 || '', kernelDecision: observation.action || 'observed',
      } }]
    }
    return []
  }
  if (observation.type !== 'registry_change') return []

  const targetPath = observation.target || observation.path || ''
  const target = normalizeRegistryTarget(targetPath, registryValueName(observation), actor?.identity?.userSid || '')
  const payloadPath = registryPayload(observation) || String(detailsObject(observation.details?.serviceSnapshot).imagePath || '')
  const payloadIdentity = detailsObject(observation.details?.payloadIdentity) as PayloadIdentity
  const common = {
    canonicalKey: target.canonicalKey,
    canonicalValue: target.canonicalValue,
    registryView: target.view,
    registryScope: target.scope,
    payloadPath,
    payloadSha256: payloadIdentity.sha256 || '',
    payloadSignatureTrusted: payloadIdentity.signatureTrusted ?? null,
    actorPublisher: actor?.identity?.publisher || '',
    kernelDecision: observation.action || 'observed',
  }
  if (target.family === 'product') {
    return [{ ruleId: 'EDR-DEF-001', target: targetPath, evidence: {
      ...common, protectedTarget: target.canonicalKey,
      maintenanceChallenge: observation.details?.maintenanceChallenge === true,
    } }]
  }
  if (target.family === 'service_driver') {
    const service = detailsObject(observation.details?.serviceSnapshot)
    const driver = Number(service.type || 0) === 1 || Number(service.type || 0) === 2
    const autoStart = Number(service.start ?? 4) <= 2
    const risky = suspiciousPayload(String(service.imagePath || payloadPath), payloadIdentity) &&
      (driver || autoStart || ['imagepath', 'start', 'type', 'objectname'].includes(target.canonicalValue))
    if (risky && !isBoundInstallerTransaction(observation, target, payloadIdentity)) {
      return [{ ruleId: 'EDR-PERSIST-001', target: targetPath, evidence: {
        ...common, serviceName: target.serviceName, serviceType: Number(service.type || 0),
        startType: Number(service.start ?? -1), account: String(service.account || ''),
        driver, catalogTrusted: payloadIdentity.catalogTrusted ?? null,
        installerTransaction: false,
      } }]
    }
    return []
  }
  if (['run', 'logon', 'ifeo', 'silent_process_exit', 'appinit', 'appcert', 'active_setup', 'authentication_package'].includes(target.family)) {
    if (target.highRisk || suspiciousPayload(payloadPath, payloadIdentity)) {
      return [{ ruleId: 'EDR-PERSIST-002', target: targetPath, evidence: { ...common, registryFamily: target.family } }]
    }
    return []
  }
  if (target.family === 'com_hijack' || target.family === 'protocol_hijack') {
    if (target.scope === 'user' || suspiciousPayload(payloadPath, payloadIdentity)) {
      return [{ ruleId: 'EDR-PERSIST-003', target: targetPath, evidence: {
        ...common, registrationTarget: target.family, ownership: target.scope,
      } }]
    }
  }
  return []
}
