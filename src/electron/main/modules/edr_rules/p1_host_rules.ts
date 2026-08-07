import { win32 } from 'node:path'
import type { EdrObservation, EdrProcessNode } from '../edr_types'

export interface EdrP1HostRuleMatch {
  ruleId: 'EDR-TASK-001' | 'EDR-WMI-001' | 'EDR-MODULE-001' | 'EDR-SCRIPT-001' |
    'EDR-CRED-003' | 'EDR-ACCOUNT-001' | 'EDR-BASELINE-001'
  target: string
  evidence: Record<string, unknown>
}

const USER_WRITABLE = /\\(?:users\\[^\\]+|programdata\\(?:temp|downloads)|temp)\\/i
const CREDENTIAL_STORES = [
  /\\google\\chrome\\user data\\[^\\]+\\(?:login data|cookies|web data)$/i,
  /\\microsoft\\edge\\user data\\[^\\]+\\(?:login data|cookies|web data)$/i,
  /\\mozilla\\firefox\\profiles\\[^\\]+\\(?:logins\.json|key4\.db|cookies\.sqlite)$/i,
  /\\microsoft\\credentials\\/i,
  /\\microsoft\\protect\\/i,
  /\\vault\\/i,
]
const TRUSTED_BROWSER_NAMES = new Set(['chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe'])
const HIGH_RISK_MODULE_HOSTS = new Set(['rundll32.exe', 'regsvr32.exe', 'mshta.exe', 'dllhost.exe'])
const BASELINE_FAMILIES = new Set([
  'service', 'driver', 'autorun', 'com', 'office_addin', 'browser_extension', 'firewall_rule',
])

function object(value: unknown): Record<string, any> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, any> : {}
}

function changed(observation: EdrObservation): boolean {
  return observation.action === 'created' || observation.action === 'changed'
}

export function inspectP1HostObservation(
  observation: EdrObservation,
  actor?: EdrProcessNode,
): EdrP1HostRuleMatch[] {
  const details = object(observation.details)
  if (observation.type === 'task_change' && changed(observation) && actor) {
    const action = String(details.action || '')
    const privileged = /^(system|localsystem|nt authority\\system)$/i.test(String(details.principal || ''))
    const suspiciousAction = USER_WRITABLE.test(action.replace(/\//g, '\\')) ||
      /(?:powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)(?:\.exe)?$/i.test(win32.basename(action))
    if (suspiciousAction && (privileged || details.hidden === true || /(?:boot|logon|startup)/i.test(String(details.trigger || '')))) {
      return [{ ruleId: 'EDR-TASK-001', target: observation.target || '', evidence: {
        taskAction: action, author: String(details.author || ''), principal: String(details.principal || ''),
        trigger: String(details.trigger || ''), hidden: details.hidden === true,
        actorProcessKey: actor?.processKey || String(details.actorProcessKey || ''),
      } }]
    }
  }
  if (observation.type === 'wmi_activity' && changed(observation) && actor &&
      details.filterId && details.consumerId && details.bindingId) {
    return [{ ruleId: 'EDR-WMI-001', target: observation.target || '', evidence: {
      filter: String(details.filterId), consumer: String(details.consumerId), binding: String(details.bindingId),
      actorProcessKey: actor?.processKey || String(details.actorProcessKey || ''),
    } }]
  }
  if (observation.type === 'image_load') {
    const moduleIdentity = object(details.imageIdentity)
    const hostIdentity = Object.keys(object(details.hostIdentity)).length ? object(details.hostIdentity) : object(actor?.identity)
    const modulePath = String(observation.path || observation.target || '')
    const highRiskHost = HIGH_RISK_MODULE_HOSTS.has(actor?.processName.toLowerCase() || '')
    const publisherMismatch = Boolean(hostIdentity.publisher && moduleIdentity.publisher &&
      String(hostIdentity.publisher).toLowerCase() !== String(moduleIdentity.publisher).toLowerCase())
    if (USER_WRITABLE.test(modulePath) && moduleIdentity.signatureTrusted !== true &&
        (hostIdentity.signatureTrusted === true || publisherMismatch || highRiskHost)) {
      return [{ ruleId: 'EDR-MODULE-001', target: modulePath, evidence: {
        hostPath: actor?.imagePath || '', hostPublisher: String(hostIdentity.publisher || ''),
        modulePublisher: String(moduleIdentity.publisher || ''), publisherMismatch, highRiskHost,
        moduleSha256: String(moduleIdentity.sha256 || ''),
      } }]
    }
  }
  if (observation.type === 'script_content' && details.provider === 'amsi' && details.providerAvailable === true &&
      ['malicious', 'suspicious'].includes(String(details.verdict || '').toLowerCase()) &&
      (details.childEffect === true || String(details.documentOrigin || '').toLowerCase() === 'internet')) {
    return [{ ruleId: 'EDR-SCRIPT-001', target: observation.target || actor?.imagePath || '', evidence: {
      provider: 'amsi', verdict: String(details.verdict), contentSha256: String(details.contentSha256 || ''),
      documentOrigin: String(details.documentOrigin || ''), childEffect: details.childEffect === true,
    } }]
  }
  if (observation.type === 'file_read' && actor) {
    const path = String(observation.path || observation.target || '').replace(/\//g, '\\')
    const trustedOwner = TRUSTED_BROWSER_NAMES.has(actor.processName.toLowerCase()) && actor.identity?.signatureTrusted === true
    if (!trustedOwner && CREDENTIAL_STORES.some((pattern) => pattern.test(path))) {
      return [{ ruleId: 'EDR-CRED-003', target: path, evidence: {
        credentialStore: win32.basename(path), accessMode: 'read', actorPublisher: actor.identity?.publisher || '',
      } }]
    }
  }
  if (observation.type === 'account_change' && changed(observation) && details.enabled === true &&
      (details.administrator === true || details.remoteDesktopUser === true)) {
    return [{ ruleId: 'EDR-ACCOUNT-001', target: observation.target || String(details.name || ''), evidence: {
      account: String(details.name || observation.target || ''), administrator: details.administrator === true,
      remoteDesktopUser: details.remoteDesktopUser === true, actorProcessKey: actor?.processKey || String(details.actorProcessKey || ''),
      locallyAuthoritative: details.source === 'local_sensor',
    } }]
  }
  if (observation.type === 'persistence_drift' && details.baselineSigned === true &&
      BASELINE_FAMILIES.has(String(details.inventoryFamily || '')) &&
      (actor?.processKey || details.actorProcessKey) && /^[a-f0-9]{64}$/i.test(String(details.beforeDigest || '')) &&
      /^[a-f0-9]{64}$/i.test(String(details.afterDigest || '')) && details.beforeDigest !== details.afterDigest) {
    return [{ ruleId: 'EDR-BASELINE-001', target: observation.target || String(details.inventoryFamily), evidence: {
      inventoryFamily: String(details.inventoryFamily), beforeDigest: String(details.beforeDigest),
      afterDigest: String(details.afterDigest), actorProcessKey: actor?.processKey || String(details.actorProcessKey),
      signedBaseline: true,
      encryptedBlobRef: String(details.encryptedBlobRef || ''),
      trustedBlob: details.trustedBlob === true,
      rollbackSupported: details.rollbackSupported === true,
      aclDigest: String(details.aclDigest || ''),
      originalType: String(details.originalType || ''),
    } }]
  }
  return []
}
