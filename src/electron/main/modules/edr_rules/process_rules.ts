import type { EdrObservation, EdrProcessNode } from '../edr_types'
import { inspectScriptCommandLine, type EdrScriptCommandInspection } from '../edr_command_line'

export interface EdrProcessRuleMatch {
  ruleId: 'EDR-PROC-001' | 'EDR-PROC-002'
  target: string
  evidence: Record<string, unknown>
}

export interface EdrScriptCandidate {
  timestampMs: number
  processKey: string
  target: string
  evidence: Record<string, unknown>
}

const USER_WRITABLE_MARKERS = [
  '\\appdata\\', '\\temp\\', '\\downloads\\', '\\desktop\\',
  '\\browser\\cache\\', '\\inetcache\\', '\\content.outlook\\',
]
const SUSPICIOUS_CHILDREN = new Set([
  'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe',
  'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe',
])
const SCRIPT_HOSTS = new Set(['powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe'])
const RISKY_PARENTS = new Set([
  'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'acrord32.exe',
  'chrome.exe', 'msedge.exe', 'firefox.exe', 'wechat.exe', 'weixin.exe',
  'qq.exe', 'winrar.exe', '7zfm.exe',
])
const INSTALLER_PARENTS = new Set(['msiexec.exe', 'trustedinstaller.exe', 'tiworker.exe'])

function normalizedPath(value: string): string {
  return String(value || '').replace(/\//g, '\\').replace(/\\+/g, '\\').toLowerCase()
}

export function isUserWritableExecutionPath(value: string): boolean {
  const normalized = normalizedPath(value)
  return normalized.includes('\\users\\') && USER_WRITABLE_MARKERS.some((marker) => normalized.includes(marker))
}

function approvedInstallerTransaction(observation: EdrObservation, node: EdrProcessNode, parent: EdrProcessNode | undefined): boolean {
  const ownedRoot = typeof observation.details?.ownedInstallRoot === 'string' ? normalizedPath(observation.details.ownedInstallRoot) : ''
  const imagePath = normalizedPath(node.imagePath)
  const payloadSha256 = typeof observation.details?.payloadSha256 === 'string' ? observation.details.payloadSha256.toLowerCase() : ''
  return Boolean(observation.details?.installerTransaction === true && parent?.identity?.signatureTrusted === true &&
    INSTALLER_PARENTS.has(parent.processName.toLowerCase()) && normalizedPath(parent.imagePath).includes('\\windows\\') &&
    ownedRoot && (imagePath === ownedRoot || imagePath.startsWith(`${ownedRoot}\\`)) &&
    /^[a-f0-9]{64}$/.test(payloadSha256) && payloadSha256 === node.identity?.sha256?.toLowerCase())
}

export function inspectProcessStart(
  observation: EdrObservation,
  node: EdrProcessNode,
  parent?: EdrProcessNode,
): { matches: EdrProcessRuleMatch[]; scriptCandidate?: EdrScriptCandidate } {
  const matches: EdrProcessRuleMatch[] = []
  const userWritable = isUserWritableExecutionPath(node.imagePath)
  const installerTransaction = approvedInstallerTransaction(observation, node, parent)
  if (userWritable && node.identity?.signatureTrusted !== true && !installerTransaction) {
    matches.push({
      ruleId: 'EDR-PROC-001',
      target: node.imagePath,
      evidence: {
        imagePath: node.imagePath,
        source: normalizedPath(node.imagePath).includes('\\downloads\\') ? 'downloads' : 'user-writable',
        signatureTrusted: node.identity?.signatureTrusted ?? null,
        sha256: node.identity?.sha256 || '',
        publisher: node.identity?.publisher || '',
        parentProcessKey: parent?.processKey || '',
        parentProcessName: parent?.processName || '',
        installerTransaction,
      },
    })
  }
  if (parent && RISKY_PARENTS.has(parent.processName.toLowerCase()) &&
      (SUSPICIOUS_CHILDREN.has(node.processName.toLowerCase()) || userWritable)) {
    matches.push({
      ruleId: 'EDR-PROC-002',
      target: node.imagePath,
      evidence: {
        parentProcessKey: parent.processKey,
        parentProcessName: parent.processName,
        parentPublisher: parent.identity?.publisher || '',
        childProcessName: node.processName,
        childImagePath: node.imagePath,
      },
    })
  }

  const commandLine = typeof observation.details?.commandLine === 'string' ? observation.details.commandLine : ''
  const inspection: EdrScriptCommandInspection = SCRIPT_HOSTS.has(node.processName.toLowerCase())
    ? inspectScriptCommandLine(commandLine)
    : { tokens: [], executionSignals: [], effectSignals: [], suspicious: false }
  return {
    matches,
    ...(inspection.suspicious ? {
      scriptCandidate: {
        timestampMs: observation.timestampMs,
        processKey: node.processKey,
        target: node.imagePath,
        evidence: {
          commandExecutable: inspection.tokens[0]?.toLowerCase() || '',
          commandTokenCount: inspection.tokens.length,
          executionSignals: inspection.executionSignals,
          commandEffectSignals: inspection.effectSignals,
        },
      },
    } : {}),
  }
}
