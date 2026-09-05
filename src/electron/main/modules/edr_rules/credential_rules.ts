import type { EdrObservation, EdrProcessNode } from '../edr_types'

export const PROCESS_CREATE_THREAD = 0x0002
export const PROCESS_VM_OPERATION = 0x0008
export const PROCESS_VM_READ = 0x0010
export const PROCESS_VM_WRITE = 0x0020
export const PROCESS_DUP_HANDLE = 0x0040
export const THREAD_SET_CONTEXT = 0x0010

export interface EdrCredentialRuleMatch {
  ruleId: 'EDR-MEM-001' | 'EDR-CRED-001' | 'EDR-CRED-002'
  target: string
  evidence: Record<string, unknown>
}

export interface CredentialStoreClassification {
  credentialStore: boolean
  shadowCopy: boolean
  family: 'sam' | 'security' | 'system' | 'ntds' | 'lsa' | 'dpapi' | 'browser' | 'other'
  normalizedTarget: string
}

function normalizeTarget(value: string): string {
  return String(value || '').replace(/^\\\\\?\\/i, '').replace(/\//g, '\\').replace(/\\+/g, '\\').toLowerCase()
}

function numeric(value: unknown): number {
  return Number.isFinite(Number(value)) ? Number(value) >>> 0 : 0
}

export function isProcessInjectionAccess(access: number): boolean {
  return Boolean((numeric(access) & (PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE)) !== 0)
}

export function isCredentialProcessAccess(access: number): boolean {
  return Boolean((numeric(access) & (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
    PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE)) !== 0)
}

export function isCredentialThreadAccess(access: number): boolean {
  return Boolean(numeric(access) & (THREAD_SET_CONTEXT | 0x0002 | 0x0001 | 0x0200))
}

export function classifyCredentialStoreTarget(value: string): CredentialStoreClassification {
  const target = normalizeTarget(value)
  const shadowCopy = /(?:^|\\)device\\harddiskvolumeshadowcopy\d+(?:\\|$)/.test(target)
  let family: CredentialStoreClassification['family'] = 'other'
  if (/\\windows\\system32\\config\\sam(?:$|[.:\\])/.test(target)) family = 'sam'
  else if (/\\windows\\system32\\config\\security(?:$|[.:\\])/.test(target)) family = 'security'
  else if (/\\windows\\system32\\config\\system(?:$|[.:\\])/.test(target)) family = 'system'
  else if (/\\(?:windows\\)?ntds\\ntds\.dit(?:$|[.:\\])/.test(target)) family = 'ntds'
  else if (/\\system32\\config\\systemprofile\\appdata\\roaming\\microsoft\\protect(?:\\|$)/.test(target)) family = 'dpapi'
  else if (/\\microsoft\\protect\\s-1-5-[^\\]+(?:\\|$)/.test(target)) family = 'dpapi'
  else if (/\\(?:chrome|edge|chromium|brave-browser)\\user data\\[^\\]+\\(?:login data|cookies)(?:$|[.:\\])/.test(target)) family = 'browser'
  else if (/\\mozilla\\firefox\\profiles\\[^\\]+\\(?:logins\.json|key4\.db)(?:$|[.:\\])/.test(target)) family = 'browser'
  else if (/\\control\\lsa(?:\\|$)/.test(target)) family = 'lsa'
  return { credentialStore: family !== 'other', shadowCopy, family, normalizedTarget: target }
}

function isProtectedInstallPath(value: string): boolean {
  const path = normalizeTarget(value)
  return path.startsWith('c:\\windows\\') || path.startsWith('c:\\program files\\') ||
    path.startsWith('c:\\program files (x86)\\')
}

function isApprovedBackup(observation: EdrObservation, actor?: EdrProcessNode): boolean {
  const details = observation.details || {}
  const expiresAtMs = Number(details.backupWindowExpiresAtMs || 0)
  const destination = normalizeTarget(String(details.backupDestination || ''))
  const publisher = String(actor?.identity?.publisher || '').toLowerCase()
  const signerApproved = actor?.identity?.signatureTrusted === true &&
    (publisher.includes('microsoft') || details.securityProductSigner === true)
  return details.backupTransaction === true && expiresAtMs >= observation.timestampMs &&
    expiresAtMs - observation.timestampMs <= 15 * 60_000 && Boolean(destination) &&
    (destination.startsWith('c:\\programdata\\') || destination.startsWith('c:\\windows\\temp\\')) &&
    signerApproved && isProtectedInstallPath(actor?.imagePath || '') &&
    /^s-1-5-80-/i.test(actor?.identity?.userSid || '')
}

export function inspectCredentialObservation(
  observation: EdrObservation,
  actor?: EdrProcessNode,
  targetProcess?: EdrProcessNode,
): EdrCredentialRuleMatch[] {
  const details = observation.details || {}
  const matches: EdrCredentialRuleMatch[] = []
  if (observation.type === 'handle_access') {
    const objectType = numeric(details.objectType)
    const requestedAccess = numeric(details.requestedAccess)
    const targetFlags = numeric(details.targetFlags)
    const target = targetProcess?.imagePath || String(details.targetProcessName || observation.target || '')
    if ((objectType === 1 && isProcessInjectionAccess(requestedAccess)) ||
        (objectType === 2 && Boolean(requestedAccess & THREAD_SET_CONTEXT))) {
      matches.push({ ruleId: 'EDR-MEM-001', target, evidence: {
        targetProcessKey: targetProcess?.processKey || String(details.targetProcessKey || ''),
        objectType, requestedAccess, grantedAccess: numeric(details.grantedAccess),
        removedAccess: numeric(details.removedAccess),
      } })
    }
    if ((targetFlags & 0x01) !== 0 &&
        ((objectType === 1 && isCredentialProcessAccess(requestedAccess)) ||
         (objectType === 2 && isCredentialThreadAccess(requestedAccess)))) {
      matches.push({ ruleId: 'EDR-CRED-001', target, evidence: {
        targetProcessKey: targetProcess?.processKey || String(details.targetProcessKey || ''),
        targetProcessName: targetProcess?.processName || String(details.targetProcessName || ''),
        requestedAccess, grantedAccess: numeric(details.grantedAccess),
        removedAccess: numeric(details.removedAccess), kernelDecision: observation.action || 'observed',
      } })
    }
    return matches
  }

  const registryRecord = Array.isArray(details.records)
    ? details.records.find((record: any) => record?.kind === 'registry') as Record<string, unknown> | undefined
    : undefined
  const registryCredential = observation.type === 'registry_change' && numeric(registryRecord?.targetFamily) === 3
  const classification = classifyCredentialStoreTarget(observation.path || observation.target || '')
  const fileCredential = ['file_create', 'file_read', 'file_write', 'file_delete', 'file_rename'].includes(observation.type) &&
    (classification.credentialStore || (classification.shadowCopy && classification.family !== 'other'))
  if ((registryCredential || fileCredential) && !isApprovedBackup(observation, actor)) {
    matches.push({ ruleId: 'EDR-CRED-002', target: observation.path || observation.target || '', evidence: {
      normalizedTarget: classification.normalizedTarget || normalizeTarget(observation.target || ''),
      targetFamily: registryCredential ? 'credential_registry' : classification.family,
      shadowCopy: classification.shadowCopy,
      operation: observation.type,
      kernelDecision: observation.action || 'observed',
    } })
  }
  return matches
}
