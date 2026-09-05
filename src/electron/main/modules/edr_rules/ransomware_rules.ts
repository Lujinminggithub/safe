import { win32 } from 'node:path'
import { tokenizeWindowsCommandLine } from '../edr_command_line'
import { EdrRateWindow } from '../edr_rate_window'
import type { EdrObservation, EdrPolicy, EdrProcessNode } from '../edr_types'

export interface EdrRansomwareRuleMatch {
  ruleId: 'EDR-RANSOM-001' | 'EDR-RANSOM-002'
  target: string
  evidence: Record<string, unknown>
}

interface FileMutationEvidence {
  path: string
  directory: string
  operation: string
  extensionChanged: boolean
  replacement: boolean
}

const PROTECTED_EXTENSIONS = new Set([
  '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.txt', '.rtf', '.csv',
  '.jpg', '.jpeg', '.png', '.bmp', '.tif', '.tiff', '.psd', '.dwg', '.zip', '.7z',
  '.rar', '.sql', '.db', '.sqlite', '.pst', '.ost', '.pem', '.key', '.cer', '.pfx',
])
const RECOVERY_SERVICES = new Set(['vss', 'swprv', 'sdrsvc', 'wbengine'])

function normalizePath(value: unknown): string {
  return String(value || '').replace(/\//g, '\\').replace(/\\+/g, '\\').toLowerCase()
}

function isProtectedUserFile(path: string): boolean {
  if (!path || /\\(?:windows|program files(?: \(x86\))?|programdata)\\/.test(path)) return false
  if (/\\(?:appdata\\local\\temp|temp|cache|node_modules|\.git)\\/.test(path)) return false
  return PROTECTED_EXTENSIONS.has(win32.extname(path).toLowerCase()) || /\\users\\[^\\]+\\(?:documents|desktop|pictures)\\/.test(path)
}

function backupWorkflowApproved(observation: EdrObservation, actor?: EdrProcessNode): boolean {
  const details = observation.details || {}
  return details.backupTransaction === true && details.interactiveConfirmed === true &&
    actor?.identity?.signatureTrusted === true && Number(details.backupWindowExpiresAtMs || 0) >= observation.timestampMs &&
    String(details.backupPublisher || '').toLowerCase() === String(actor.identity.publisher || '').toLowerCase() &&
    /^[a-f0-9]{64}$/i.test(String(details.backupSha256 || '')) &&
    String(details.backupSha256).toLowerCase() === String(actor.identity.sha256 || '').toLowerCase()
}

function destructiveWorkflowApproved(
  observation: EdrObservation,
  actor: EdrProcessNode,
  distinctFiles: number,
  distinctDirectories: number,
): boolean {
  const details = observation.details || {}
  const destination = normalizePath(details.backupDestination)
  return backupWorkflowApproved(observation, actor) && Boolean(destination) &&
    ['backup', 'sync'].includes(String(details.backupDestinationType || '').toLowerCase()) &&
    Number.isInteger(details.baselineMaxMutations) && Number(details.baselineMaxMutations) >= distinctFiles &&
    Number(details.baselineMaxMutations) <= 100_000 &&
    Number.isInteger(details.baselineMaxDirectories) && Number(details.baselineMaxDirectories) >= distinctDirectories &&
    Number(details.baselineMaxDirectories) <= 4096
}

function commandRecoveryTarget(commandLine: string): { target: string; operation: string } | null {
  const tokens = tokenizeWindowsCommandLine(commandLine).map((token) => token.toLowerCase())
  if (!tokens.length) return null
  const executable = win32.basename(tokens[0]).replace(/\.exe$/, '')
  const args = tokens.slice(1)
  const joined = args.join(' ')
  const has = (...values: string[]) => values.every((value) => args.includes(value))
  if (executable === 'vssadmin' && has('delete', 'shadows')) return { target: 'shadow-copies', operation: 'vssadmin-delete' }
  if (executable === 'wmic' && args.includes('shadowcopy') && args.includes('delete')) return { target: 'shadow-copies', operation: 'wmic-delete' }
  if (executable === 'wbadmin' && args[0] === 'delete' && ['catalog', 'systemstatebackup'].includes(args[1] || '')) {
    return { target: args[1], operation: 'wbadmin-delete' }
  }
  if (executable === 'reagentc' && args.includes('/disable')) return { target: 'windows-recovery-environment', operation: 'reagentc-disable' }
  if (executable === 'bcdedit' && args.includes('/set') &&
      ((args.includes('recoveryenabled') && args.includes('no')) ||
       (args.includes('bootstatuspolicy') && args.includes('ignoreallfailures')))) {
    return { target: 'boot-recovery-policy', operation: 'bcdedit-disable-recovery' }
  }
  if (['powershell', 'pwsh'].includes(executable) &&
      (/\b(remove-wmiobject|remove-ciminstance)\b/.test(joined) && /\bwin32_shadowcopy\b/.test(joined))) {
    return { target: 'shadow-copies', operation: 'powershell-delete' }
  }
  if (executable === 'sc' && ['stop', 'config'].includes(args[0] || '') &&
      RECOVERY_SERVICES.has((args[1] || '').replace(/^['"]|['"]$/g, '')) &&
      (args[0] === 'stop' || /\bstart=\s*disabled\b/.test(joined))) {
    return { target: args[1], operation: `service-${args[0]}` }
  }
  if (executable === 'net' && args[0] === 'stop' && RECOVERY_SERVICES.has(args[1] || '')) {
    return { target: args[1], operation: 'service-stop' }
  }
  return null
}

function registryRecoveryTarget(observation: EdrObservation): { target: string; operation: string } | null {
  const path = normalizePath(observation.target || observation.path)
  const value = String(observation.details?.registryValueName || '').toLowerCase()
  const numeric = Number(observation.details?.registryNumericData)
  const service = /^hklm\\system\\currentcontrolset\\services\\([^\\]+)$/.exec(path)?.[1] ||
    /^registry\\machine\\system\\currentcontrolset\\services\\([^\\]+)$/.exec(path)?.[1]
  if (service && RECOVERY_SERVICES.has(service) && value === 'start' && numeric === 4) {
    return { target: `service:${service}`, operation: 'disable-service' }
  }
  if (/\\software\\microsoft\\windows nt\\currentversion\\systemrestore$/.test(path) &&
      ['disablesr', 'disableconfig'].includes(value) && numeric === 1) {
    return { target: 'system-restore', operation: 'disable-system-restore' }
  }
  return null
}

export class EdrRansomwareInspector {
  private readonly mutations = new EdrRateWindow<FileMutationEvidence>()

  inspect(observation: EdrObservation, actor: EdrProcessNode | undefined, policy: EdrPolicy): EdrRansomwareRuleMatch[] {
    if (!actor) return []
    if (observation.type === 'process_start') {
      const recovery = commandRecoveryTarget(String(observation.details?.commandLine || ''))
      if (recovery && !backupWorkflowApproved(observation, actor)) {
        return [{ ruleId: 'EDR-RANSOM-002', target: recovery.target, evidence: {
          recoveryTarget: recovery.target, operation: recovery.operation,
          kernelDecision: observation.action || 'observed', commandLinePresent: true,
        } }]
      }
    }
    if (observation.type === 'registry_change') {
      const recovery = registryRecoveryTarget(observation)
      if (recovery && !backupWorkflowApproved(observation, actor)) {
        return [{ ruleId: 'EDR-RANSOM-002', target: observation.target || observation.path || recovery.target, evidence: {
          recoveryTarget: recovery.target, operation: recovery.operation,
          kernelDecision: observation.action || 'observed',
        } }]
      }
    }
    if (!['file_write', 'file_delete', 'file_rename'].includes(observation.type)) return []
    const path = normalizePath(observation.path)
    if (!isProtectedUserFile(path)) return []
    const originalPath = normalizePath(observation.details?.originalPath)
    const extensionChanged = observation.details?.extensionChanged === true ||
      Boolean(originalPath && win32.extname(originalPath) !== win32.extname(path))
    const replacement = observation.type === 'file_delete' || extensionChanged ||
      observation.details?.contentReplaced === true || Number(observation.details?.replacementRatio || 0) >= 0.8 ||
      Number(observation.details?.entropyDelta || 0) >= 1.5
    const values = this.mutations.add(actor.processKey, observation.timestampMs, policy.ransomwareWindowMs, {
      path, directory: win32.dirname(path), operation: observation.type, extensionChanged, replacement,
    })
    const byPath = new Map<string, FileMutationEvidence>()
    for (const item of values) byPath.set(item.value.path, item.value)
    const distinct = [...byPath.values()]
    const directories = new Set(distinct.map((item) => item.directory))
    const extensionChanges = distinct.filter((item) => item.extensionChanged).length
    const replacementEvents = distinct.filter((item) => item.replacement).length
    if (distinct.length < policy.ransomwareDistinctFileThreshold ||
        directories.size < policy.ransomwareDistinctDirectoryThreshold ||
        replacementEvents < Math.min(3, policy.ransomwareDistinctFileThreshold)) return []
    if (destructiveWorkflowApproved(observation, actor, distinct.length, directories.size)) return []
    return [{ ruleId: 'EDR-RANSOM-001', target: observation.path || '', evidence: {
      distinctFiles: distinct.length,
      distinctDirectories: directories.size,
      extensionChanges,
      replacementEvents,
      operations: [...new Set(distinct.map((item) => item.operation))],
      windowMs: policy.ransomwareWindowMs,
      replacementPattern: extensionChanges > 0 ? 'extension-change' : 'destructive-replacement',
    } }]
  }
}
