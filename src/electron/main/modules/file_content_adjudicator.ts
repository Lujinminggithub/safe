import { stat } from 'node:fs/promises'
import { getPersistedPolicy } from './policy_store'
import { scanFileContent } from './content_scanner'
import type { ContentScanResult } from './content_scan_types'
import { isPackagedRuntime, runtimeResourcesPath } from './runtime'

export interface FileVerdictResult {
  fileName: string
  policyGeneration: number
  action: 'allow' | 'log' | 'block' | 'quarantine'
  ttlSeconds: number
  sha256?: string
  reason: string
  evidence?: ContentScanResult
}

const verdictCache = new Map<string, { expiresAt: number; result: FileVerdictResult }>()
const pendingVerdicts = new Map<string, Promise<FileVerdictResult>>()

function cacheKey(path: string, generation: number, size: number, modifiedMs: number): string {
  return `${generation}:${size}:${modifiedMs}:${path.toLowerCase()}`
}

export async function adjudicateFile(fileName: string, channel = 'local'): Promise<FileVerdictResult | null> {
  const policy = getPersistedPolicy()
  const config = policy.fileContentInspection
  if (!config?.enabled || !fileName) return null

  const timeoutMs = config.timeoutMs
  try {
    const fileInfo = await stat(fileName)
    const key = cacheKey(fileName, policy.policyGeneration, fileInfo.size, fileInfo.mtimeMs)
    const cached = verdictCache.get(key)
    if (cached && cached.expiresAt > Date.now()) return cached.result
    const pending = pendingVerdicts.get(key)
    if (pending) return pending
    const scan = (async (): Promise<FileVerdictResult> => {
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
        runtimeResourcesPath: isPackagedRuntime() ? runtimeResourcesPath() : undefined,
      }, timeoutMs)
      const matched = evidence.matches.length > 0
      const result: FileVerdictResult = {
        fileName,
        policyGeneration: policy.policyGeneration,
        action: matched ? config.matchAction : 'allow',
        ttlSeconds: config.verdictTtlSeconds,
        sha256: evidence.sha256,
        reason: matched
          ? evidence.matches.map((match) => `${match.kind}:${match.ruleId}`).slice(0, 8).join(',')
          : 'content-clean',
        evidence,
      }
      verdictCache.set(key, { expiresAt: Date.now() + config.verdictTtlSeconds * 1000, result })
      return result
    })()
    pendingVerdicts.set(key, scan)
    try { return await scan } finally { pendingVerdicts.delete(key) }
  } catch (error: any) {
    const channelKey = channel === 'network_share' ? 'networkShare' : channel
    const failureAction = config.failureModeByChannel?.[channelKey] ||
      (config.failureMode === 'closed' ? 'block' : 'log')
    const result: FileVerdictResult = {
      fileName,
      policyGeneration: policy.policyGeneration,
      action: failureAction,
      ttlSeconds: Math.min(config.verdictTtlSeconds, 5),
      reason: error?.message || 'CONTENT_SCAN_FAILED',
    }
    return result
  }
}

export function invalidateFileVerdicts(): void {
  verdictCache.clear()
  pendingVerdicts.clear()
}
