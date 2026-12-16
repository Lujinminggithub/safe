import { stat } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { getPersistedPolicy } from './policy_store'
import { scanFileContent } from './content_scanner'
import type { ContentScanResult } from './content_scan_types'
import {
  isPackagedRuntime, runtimeExecutablePath, runtimePath, runtimeResourcesPath,
} from './runtime'
import { evaluateUnifiedPolicy } from './policy_matrix'
import type { ProcessIdentity } from './process_identity'
import {
  classificationCacheKey, clearClassificationCache, getCachedClassification, setCachedClassification,
} from './file_classification_cache'

export interface FileVerdictResult {
  fileName: string
  policyGeneration: number
  action: 'allow' | 'log' | 'block' | 'quarantine'
  ttlSeconds: number
  sha256?: string
  reason: string
  evidence?: ContentScanResult
  processIdentity?: ProcessIdentity
}

export interface FileAdjudicationContext {
  policySnapshot?: any
  processId?: number
  processName?: string
  direction?: string
  identity?: ProcessIdentity
  forceInspection?: boolean
  ocrImageVariants?: Buffer[]
}

const verdictCache = new Map<string, { expiresAt: number; evidence: ContentScanResult }>()
const pendingVerdicts = new Map<string, Promise<ContentScanResult>>()

function channelFailureKey(channel: string): string {
  if (channel === 'network_share') return 'networkShare'
  if (channel === 'cloud_drive') return 'cloudDrive'
  return channel
}

function identityIsTrusted(policy: any, channel: string, identity?: ProcessIdentity): boolean {
  if (channel !== 'im' && channel !== 'cloud_drive') return true
  const configured = channel === 'im'
    ? policy.applicationControl?.imTrustedPublishers
    : policy.applicationControl?.cloudTrustedPublishers
  if (!Array.isArray(configured) || configured.length === 0) return true
  const publisher = String(identity?.publisher || '').toLowerCase()
  return identity?.available === true && identity.signatureTrusted === true &&
    configured.some((item: unknown) => publisher.includes(String(item).toLowerCase()))
}

function normalizedWindowsPath(value: string): string {
  return value.replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase()
}

function pathIsWithin(fileName: string, directory: string): boolean {
  const filePath = normalizedWindowsPath(fileName)
  const root = normalizedWindowsPath(directory)
  if (!root) return false
  if (filePath === root || filePath.startsWith(`${root}\\`)) return true
  const driveRelativeRoot = /^[a-z]:\\/i.test(root) ? root.slice(2) : ''
  return driveRelativeRoot.length > 1 &&
    (filePath.endsWith(driveRelativeRoot) || filePath.includes(`${driveRelativeRoot}\\`))
}

function isInternalRuntimeRead(fileName: string, context?: FileAdjudicationContext): boolean {
  const processName = normalizedWindowsPath(context?.processName || '')
  if (processName !== 'personalsafer.exe' && !processName.endsWith('\\personalsafer.exe')) {
    return false
  }

  let executable = ''
  try { executable = runtimeExecutablePath() } catch { return false }
  const identityImage = context?.identity?.imagePath || ''
  if (!identityImage || normalizedWindowsPath(identityImage) !== normalizedWindowsPath(executable)) {
    return false
  }

  const roots = [
    dirname(executable),
    join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer'),
  ]
  try { roots.push(runtimePath('userData')) } catch {}
  try { roots.push(join(runtimePath('temp'), 'PersonalSafer')) } catch {}
  return roots.some((root) => pathIsWithin(fileName, root))
}

export async function adjudicateFile(fileName: string, channel = 'local',
  context?: FileAdjudicationContext): Promise<FileVerdictResult | null> {
  const policy = context?.policySnapshot || getPersistedPolicy()
  const config = policy.fileContentInspection
  if (!config?.enabled || !fileName) return null
  if (!context?.forceInspection && isInternalRuntimeRead(fileName, context)) {
    return {
      fileName,
      policyGeneration: policy.policyGeneration,
      action: 'allow',
      ttlSeconds: Math.min(config.verdictTtlSeconds, 60),
      reason: 'internal-runtime-file',
      processIdentity: context?.identity,
    }
  }

  const timeoutMs = config.timeoutMs
  try {
    const fileInfo = await stat(fileName, { bigint: true })
    const fingerprint = (info: typeof fileInfo) => `${info.dev}:${info.ino}:${info.size}:${info.mtimeNs}:${info.ctimeNs}`
    const key = classificationCacheKey(fileName, policy.policyGeneration, Number(fileInfo.size), Number(fileInfo.mtimeMs), {
      device: String(fileInfo.dev), fileId: String(fileInfo.ino), changedNs: String(fileInfo.ctimeNs),
    })
    const cached = verdictCache.get(key)
    const buildVerdict = (evidence: ContentScanResult): FileVerdictResult => {
      const matched = evidence.matches.length > 0
      const fallbackAction = matched ? config.matchAction : 'allow'
      const matrixDecision = evaluateUnifiedPolicy(policy.unifiedRules, {
        channel,
        direction: context?.direction,
        classification: evidence.classification,
        identity: context?.identity,
        processName: context?.processName,
      }, fallbackAction === 'log' ? 'audit' : fallbackAction)
      const trusted = identityIsTrusted(policy, channel, context?.identity)
      const action = !trusted
        ? (config.failureModeByChannel?.[channelFailureKey(channel)] || 'block')
        : matrixDecision.action === 'audit' ? 'log' : matrixDecision.action
      return {
        fileName,
        policyGeneration: policy.policyGeneration,
        action,
        ttlSeconds: config.verdictTtlSeconds,
        sha256: evidence.sha256,
        reason: !trusted ? `untrusted-${channel}-identity`
          : matrixDecision.ruleId ? matrixDecision.explanation
            : matched ? evidence.matches.map((match) => `${match.kind}:${match.ruleId}`).slice(0, 8).join(',')
              : 'content-clean',
        evidence,
        processIdentity: context?.identity,
      }
    }
    if (cached && cached.expiresAt > Date.now()) return buildVerdict(cached.evidence)
    const persisted = getCachedClassification(key)
    if (persisted) return buildVerdict(persisted)
    const pending = pendingVerdicts.get(key)
    if (pending) return buildVerdict(await pending)
    const scan = (async (): Promise<ContentScanResult> => {
      const evidence = await scanFileContent({
        fileName,
        limits: config.limits,
        rules: {
          keywords: config.keywords,
          regexPatterns: config.regexPatterns,
          dictionaries: config.dictionaries,
          edmRecords: config.edmRecords,
          idmHashes: config.idmHashes,
          labels: config.labels,
        },
        ocr: config.ocr,
        ocrImageVariants: context?.ocrImageVariants,
        runtimeResourcesPath: isPackagedRuntime() ? runtimeResourcesPath() : undefined,
      }, timeoutMs)
      const after = await stat(fileName, { bigint: true })
      if (fingerprint(after) !== fingerprint(fileInfo)) throw new Error('CONTENT_SOURCE_CHANGED_DURING_SCAN')
      setCachedClassification(key, evidence, config.verdictTtlSeconds)
      verdictCache.set(key, { expiresAt: Date.now() + config.verdictTtlSeconds * 1000, evidence })
      return evidence
    })()
    pendingVerdicts.set(key, scan)
    try { return buildVerdict(await scan) } finally { pendingVerdicts.delete(key) }
  } catch (error: any) {
    const channelKey = channelFailureKey(channel)
    const failureAction = config.failureModeByChannel?.[channelKey] ||
      (config.failureMode === 'closed' ? 'block' : 'log')
    const result: FileVerdictResult = {
      fileName,
      policyGeneration: policy.policyGeneration,
      action: failureAction,
      ttlSeconds: Math.min(config.verdictTtlSeconds, 5),
      reason: error?.message || 'CONTENT_SCAN_FAILED',
      processIdentity: context?.identity,
    }
    return result
  }
}

export function invalidateFileVerdicts(): void {
  verdictCache.clear()
  pendingVerdicts.clear()
}

export function invalidateFileClassifications(): void {
  invalidateFileVerdicts()
  clearClassificationCache()
}
