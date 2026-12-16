import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, normalize } from 'node:path'
import { isIP } from 'node:net'
import { getDefaultPolicy } from './mock_data'
import { isPackagedRuntime, runtimePath } from './runtime'
import { normalizeUnifiedPolicyRules, validateUnifiedPolicyRules } from './policy_matrix'

type RuleLimit = { maxItems: number; maxChars: number; label: string }

const STRING_RULE_LIMITS: Record<string, RuleLimit> = {
  fileExtensions: { maxItems: 16, maxChars: 15, label: '文件扩展名' },
  processBlacklist: { maxItems: 16, maxChars: 63, label: '进程黑名单' },
  processWhitelist: { maxItems: 16, maxChars: 63, label: 'Process whitelist' },
  blockedDomains: { maxItems: 8, maxChars: 63, label: '域名规则' },
  blockedUrls: { maxItems: 4, maxChars: 47, label: 'URL 规则' },
  blockedFtpCommands: { maxItems: 8, maxChars: 15, label: 'FTP 命令规则' },
  blockedFtpPaths: { maxItems: 8, maxChars: 63, label: 'FTP 路径规则' },
  blockedFtpContentPatterns: { maxItems: 8, maxChars: 63, label: 'FTP 内容规则' },
  blockedHttpHeaders: { maxItems: 8, maxChars: 47, label: 'HTTP Header 规则' },
  blockedHttpTrailers: { maxItems: 8, maxChars: 47, label: 'HTTP Trailer 规则' },
  blockedHttpBodyPatterns: { maxItems: 8, maxChars: 63, label: 'HTTP Body 规则' },
  blockedJsonKeys: { maxItems: 8, maxChars: 31, label: 'JSON Key 规则' },
  blockedJsonPaths: { maxItems: 8, maxChars: 63, label: 'JSON Path 规则' },
  blockedJsonValues: { maxItems: 8, maxChars: 47, label: 'JSON Value 规则' },
}

let activePolicy: any = null
const POLICY_DOCUMENT_VERSION = 2

function getPolicyDirectory(): string {
  if (process.env.PS_POLICY_STORAGE_ROOT) return process.env.PS_POLICY_STORAGE_ROOT
  if (isPackagedRuntime() && process.env.PS_SYSTEM_BROKER !== '1') {
    throw new Error('POLICY_STORE_REQUIRES_SYSTEM_BROKER')
  }
  return join(runtimePath('userData'), 'config')
}

function getPolicyPath(): string {
  return join(getPolicyDirectory(), 'policy.json')
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.map((item) => String(item).trim()).filter(Boolean)
    : []
}

const SYNC_DIRECTORY_NAMES = [
  'OneDrive', 'Dropbox', 'iCloudDrive', 'Nutstore', 'BaiduNetdiskDownload',
  'BaiduNetdisk', '百度网盘', '坚果云',
]

export function discoverSyncDirectories(): string[] {
  const roots = new Set<string>()
  const profilesRoot = process.env.SystemDrive ? `${process.env.SystemDrive}\\Users` : 'C:\\Users'
  try {
    for (const entry of readdirSync(profilesRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() || /^(default|default user|public|all users)$/i.test(entry.name)) continue
      for (const child of SYNC_DIRECTORY_NAMES) {
        const candidate = join(profilesRoot, entry.name, child)
        if (existsSync(candidate)) roots.add(normalize(candidate))
      }
    }
  } catch {}
  for (const variable of ['OneDrive', 'OneDriveCommercial', 'OneDriveConsumer', 'Dropbox']) {
    const candidate = process.env[variable]
    if (candidate && isAbsolute(candidate) && existsSync(candidate)) roots.add(normalize(candidate))
  }
  return [...roots].slice(0, 4)
}

export function normalizePolicy(policy: any): any {
  const defaults = getDefaultPolicy()
  const source = policy && typeof policy === 'object' ? policy : {}
  const contentSource = source.fileContentInspection || defaults.fileContentInspection
  const defaultContentFailureAction = contentSource?.failureMode === 'closed'
    ? 'block'
    : 'log'
  const contentFailureAction = (channel: string) =>
    contentSource?.failureModeByChannel?.[channel] === 'block'
      ? 'block'
      : contentSource?.failureModeByChannel?.[channel] === 'log'
        ? 'log'
        : defaultContentFailureAction
  const configuredOcrLanguages = contentSource?.ocr?.languages
  const ocrLanguages = (configuredOcrLanguages === undefined
    ? ['eng', 'chi_sim']
    : stringArray(configuredOcrLanguages))
    .filter((value) => ['eng', 'chi_sim'].includes(value)).slice(0, 2)
  const normalized: any = {
    policyGeneration: Number.isInteger(Number(source.policyGeneration)) && Number(source.policyGeneration) > 0
      ? Number(source.policyGeneration)
      : 1,
    fileFilterEnabled: source.fileFilterEnabled !== false,
    networkFilterEnabled: source.networkFilterEnabled !== false,
    auditEnabled: source.auditEnabled !== false,
    unifiedRules: normalizeUnifiedPolicyRules(source.unifiedRules),
    endpointControls: {
      usb: {
        enabled: source.endpointControls?.usb?.enabled === true,
        blockUnlisted: source.endpointControls?.usb?.blockUnlisted === true,
        allowedInstanceIds: stringArray(source.endpointControls?.usb?.allowedInstanceIds).slice(0, 256),
        allowedVidPids: stringArray(source.endpointControls?.usb?.allowedVidPids).map((value) => value.toUpperCase()).slice(0, 256),
        allowedSerialNumbers: stringArray(source.endpointControls?.usb?.allowedSerialNumbers).slice(0, 256),
      },
      print: {
        enabled: source.endpointControls?.print?.enabled === true,
        blockedPrinterNames: stringArray(source.endpointControls?.print?.blockedPrinterNames).slice(0, 128),
        blockedDocumentPatterns: stringArray(source.endpointControls?.print?.blockedDocumentPatterns).slice(0, 128),
        inspectDocumentFiles: source.endpointControls?.print?.inspectDocumentFiles !== false,
        blockWhenContentUnavailable: source.endpointControls?.print?.blockWhenContentUnavailable === true,
      },
      clipboard: {
        enabled: source.endpointControls?.clipboard?.enabled === true,
        blockedTextPatterns: stringArray(source.endpointControls?.clipboard?.blockedTextPatterns).slice(0, 128),
        inspectFiles: source.endpointControls?.clipboard?.inspectFiles !== false,
        blockImages: source.endpointControls?.clipboard?.blockImages === true,
        blockFiles: source.endpointControls?.clipboard?.blockFiles === true,
      },
      screenshot: {
        enabled: source.endpointControls?.screenshot?.enabled === true,
        block: source.endpointControls?.screenshot?.block === true,
      },
      registry: {
        enabled: source.endpointControls?.registry?.enabled === true,
        targets: Array.isArray(source.endpointControls?.registry?.targets)
          ? source.endpointControls.registry.targets.slice(0, 128).map((target: any) => ({
            path: String(target?.path || '').trim().slice(0, 512),
            valueName: String(target?.valueName || '').trim().slice(0, 256),
            action: target?.action === 'block' ? 'block' : 'audit',
          })).filter((target: any) => target.path)
          : [],
      },
    },
    applicationControl: {
      enabled: source.applicationControl?.enabled !== false,
      imProcessNames: stringArray(source.applicationControl?.imProcessNames ?? defaults.applicationControl.imProcessNames).slice(0, 8),
      imTrustedPublishers: stringArray(source.applicationControl?.imTrustedPublishers ?? defaults.applicationControl.imTrustedPublishers).slice(0, 32),
      imSendGesture: source.applicationControl?.imSendGesture === 'ctrl-enter' ? 'ctrl-enter' : 'enter',
      cloudProcessNames: stringArray(source.applicationControl?.cloudProcessNames ?? defaults.applicationControl.cloudProcessNames).slice(0, 8),
      cloudTrustedPublishers: stringArray(source.applicationControl?.cloudTrustedPublishers ?? defaults.applicationControl.cloudTrustedPublishers).slice(0, 32),
      syncDirectories: Array.from(new Set([
        ...stringArray(source.applicationControl?.syncDirectories).filter((value) => isAbsolute(value)),
        ...(source.applicationControl?.autoDiscoverSyncDirectories === false ? [] : discoverSyncDirectories()),
      ].map((value) => normalize(value)))).slice(0, 4),
      autoDiscoverSyncDirectories: source.applicationControl?.autoDiscoverSyncDirectories !== false,
      imNetworkFallbackBlock: source.applicationControl?.imNetworkFallbackBlock === true,
      cloudNetworkFallbackBlock: source.applicationControl?.cloudNetworkFallbackBlock === true,
    },
    httpsInspection: {
      compatibilityMode: source.httpsInspection?.compatibilityMode === 'explicit-bypass' ? 'explicit-bypass' : 'strict',
      bypassDomains: stringArray(source.httpsInspection?.bypassDomains).slice(0, 256),
      bypassProcessNames: stringArray(source.httpsInspection?.bypassProcessNames).slice(0, 256),
    },
    controlPlaneOrigins: stringArray(source.controlPlaneOrigins)
      .filter((value) => {
        try {
          const url = new URL(value)
          return (url.protocol === 'https:' || url.protocol === 'wss:') && !url.username && !url.password &&
            url.origin === value
        } catch {
          return false
        }
      }).slice(0, 16),
    malwareProtection: {
      enabled: source.malwareProtection?.enabled !== false,
      realTime: {
        enabled: source.malwareProtection?.realTime?.enabled !== false,
        failureMode: source.malwareProtection?.realTime?.failureMode === 'open' ? 'open' : 'closed',
        timeoutMs: Math.min(Math.max(Number(source.malwareProtection?.realTime?.timeoutMs) || 5000, 100), 60_000),
        maxFileBytes: Math.min(Math.max(Number(source.malwareProtection?.realTime?.maxFileBytes) || 128 * 1024 * 1024, 4096), 1024 * 1024 * 1024),
      },
      quickScan: {
        enabled: source.malwareProtection?.quickScan?.enabled !== false,
        paths: stringArray(source.malwareProtection?.quickScan?.paths).filter(isAbsolute).slice(0, 64),
      },
      fullScan: { enabled: source.malwareProtection?.fullScan?.enabled !== false },
      incrementalScan: { enabled: source.malwareProtection?.incrementalScan?.enabled !== false },
      engine: {
        providers: stringArray(source.malwareProtection?.engine?.providers ?? ['clamav', 'yara_x'])
          .filter((value) => ['amsi', 'defender', 'yara_x', 'clamav', 'oem'].includes(value)).slice(0, 5),
        oemProviderId: String(source.malwareProtection?.engine?.oemProviderId || '').trim().slice(0, 128),
        oemRequired: source.malwareProtection?.engine?.oemRequired === true,
        yaraX: {
          executablePath: isAbsolute(String(source.malwareProtection?.engine?.yaraX?.executablePath || ''))
            ? normalize(String(source.malwareProtection.engine.yaraX.executablePath)).slice(0, 1024)
            : '',
          executableSha256: /^[a-f0-9]{64}$/i.test(String(source.malwareProtection?.engine?.yaraX?.executableSha256 || ''))
            ? String(source.malwareProtection.engine.yaraX.executableSha256).toLowerCase()
            : '',
          maxFileBytes: Math.min(Math.max(Number(source.malwareProtection?.engine?.yaraX?.maxFileBytes) ||
            Number(source.malwareProtection?.realTime?.maxFileBytes) || 128 * 1024 * 1024, 4096), 1024 * 1024 * 1024),
        },
        clamAv: {
          scannerPath: isAbsolute(String(source.malwareProtection?.engine?.clamAv?.scannerPath || ''))
            ? normalize(String(source.malwareProtection.engine.clamAv.scannerPath)).slice(0, 1024) : '',
          scannerSha256: /^[a-f0-9]{64}$/i.test(String(source.malwareProtection?.engine?.clamAv?.scannerSha256 || ''))
            ? String(source.malwareProtection.engine.clamAv.scannerSha256).toLowerCase() : '',
          updaterPath: isAbsolute(String(source.malwareProtection?.engine?.clamAv?.updaterPath || ''))
            ? normalize(String(source.malwareProtection.engine.clamAv.updaterPath)).slice(0, 1024) : '',
          updaterSha256: /^[a-f0-9]{64}$/i.test(String(source.malwareProtection?.engine?.clamAv?.updaterSha256 || ''))
            ? String(source.malwareProtection.engine.clamAv.updaterSha256).toLowerCase() : '',
          signaturesVersion: String(source.malwareProtection?.engine?.clamAv?.signaturesVersion || '').trim().slice(0, 128),
          maxFileBytes: Math.min(Math.max(Number(source.malwareProtection?.engine?.clamAv?.maxFileBytes) ||
            Number(source.malwareProtection?.realTime?.maxFileBytes) || 128 * 1024 * 1024, 4096), 1024 * 1024 * 1024),
        },
      },
      schedules: Array.isArray(source.malwareProtection?.schedules)
        ? source.malwareProtection.schedules.slice(0, 32).map((item: any, index: number) => ({
          id: String(item?.id || `schedule-${index + 1}`).slice(0, 128),
          enabled: item?.enabled !== false,
          type: ['quick', 'custom', 'full', 'incremental'].includes(item?.type) ? item.type : 'quick',
          intervalMinutes: Math.min(Math.max(Number(item?.intervalMinutes) || 1440, 15), 525600),
          startMinuteOfDay: Math.min(Math.max(Number(item?.startMinuteOfDay) || 0, 0), 1439),
        })) : [],
      resourceBudget: {
        maxCpuPercent: Math.min(Math.max(Number(source.malwareProtection?.resourceBudget?.maxCpuPercent) || 30, 5), 90),
        maxIoMiBPerSecond: Math.min(Math.max(Number(source.malwareProtection?.resourceBudget?.maxIoMiBPerSecond) || 40, 1), 1024),
        maxConcurrency: Math.min(Math.max(Number(source.malwareProtection?.resourceBudget?.maxConcurrency) || 2, 1), 8),
        pauseOnBattery: source.malwareProtection?.resourceBudget?.pauseOnBattery !== false,
      },
    },
    webProtection: {
      enabled: source.webProtection?.enabled !== false,
      blockedDomains: stringArray(source.webProtection?.blockedDomains)
        .map((value) => value.toLowerCase().replace(/^\.+|\.+$/g, '')).filter(Boolean).slice(0, 64),
      blockedIpPrefixes: stringArray(source.webProtection?.blockedIpPrefixes).slice(0, 128),
      reputationVersion: String(source.webProtection?.reputationVersion || '').trim().slice(0, 128),
      reputationExpiresAtMs: Math.max(0, Number(source.webProtection?.reputationExpiresAtMs) || 0),
      quicMode: source.webProtection?.quicMode === 'allow' ? 'allow' : 'block_when_inspection_required',
    },
    fileActions: { ...defaults.fileActions, ...(source.fileActions || {}) },
    networkActions: { ...defaults.networkActions, ...(source.networkActions || {}) },
    blockedPorts: Array.isArray(source.blockedPorts)
      ? source.blockedPorts.map((value: unknown) => Number(value)).filter(Number.isFinite)
      : [],
    fileContentInspection: {
      enabled: contentSource?.enabled !== false,
      maxBytes: Math.min(Math.max(Number(contentSource?.maxBytes) || 8 * 1024 * 1024, 4096), 8 * 1024 * 1024),
      timeoutMs: Math.min(Math.max(Number(contentSource?.timeoutMs) || 30_000, 100), 60_000),
      verdictTtlSeconds: Math.min(Math.max(Number(contentSource?.verdictTtlSeconds) || 300, 1), 3600),
      failureMode: contentSource?.failureMode === 'open' ? 'open' : 'closed',
      failureModeByChannel: {
        local: contentFailureAction('local'),
        vmware: contentFailureAction('vmware'),
        networkShare: contentFailureAction('networkShare'),
        removable: contentFailureAction('removable'),
        im: contentFailureAction('im'),
        cloudDrive: contentFailureAction('cloudDrive'),
      },
      brokerTimeoutSeconds: Math.min(Math.max(Number(contentSource?.brokerTimeoutSeconds) || 5, 1), 60),
      matchAction: ['log', 'block', 'quarantine'].includes(contentSource?.matchAction)
        ? contentSource.matchAction
        : 'block',
      keywords: stringArray(contentSource?.keywords).slice(0, 64),
      regexPatterns: stringArray(contentSource?.regexPatterns).slice(0, 32),
      limits: {
        maxSourceBytes: Math.min(Math.max(Number(contentSource?.limits?.maxSourceBytes) || 32 * 1024 * 1024, 4096), 128 * 1024 * 1024),
        maxExpandedBytes: Math.min(Math.max(Number(contentSource?.limits?.maxExpandedBytes) || 64 * 1024 * 1024, 4096), 256 * 1024 * 1024),
        maxExtractedTextChars: Math.min(Math.max(Number(contentSource?.limits?.maxExtractedTextChars) || 2 * 1024 * 1024, 4096), 16 * 1024 * 1024),
        maxArchiveEntries: Math.min(Math.max(Number(contentSource?.limits?.maxArchiveEntries) || 256, 1), 4096),
        maxArchiveDepth: Math.min(Math.max(Number(contentSource?.limits?.maxArchiveDepth) || 2, 0), 5),
        maxCompressionRatio: Math.min(Math.max(Number(contentSource?.limits?.maxCompressionRatio) || 100, 1), 1000),
        maxPdfPages: Math.min(Math.max(Number(contentSource?.limits?.maxPdfPages) || 50, 1), 1000),
        maxImageBytes: Math.min(Math.max(Number(contentSource?.limits?.maxImageBytes) || 16 * 1024 * 1024, 4096), 64 * 1024 * 1024),
      },
      ocr: {
        enabled: contentSource?.ocr?.enabled !== false,
        languages: ocrLanguages,
        minConfidence: Math.min(Math.max(Number(contentSource?.ocr?.minConfidence) || 50, 0), 100),
      },
      dictionaries: Array.isArray(contentSource?.dictionaries)
        ? contentSource.dictionaries.slice(0, 32).map((item: any, index: number) => ({
          id: String(item?.id || `dictionary-${index + 1}`).slice(0, 64),
          name: String(item?.name || item?.id || `Dictionary ${index + 1}`).slice(0, 128),
          terms: stringArray(item?.terms).slice(0, 2048).map((value) => value.slice(0, 256)),
          minMatches: Math.min(Math.max(Number(item?.minMatches) || 1, 1), 1000),
        }))
        : [],
      edmRecords: Array.isArray(contentSource?.edmRecords)
        ? contentSource.edmRecords.slice(0, 10000).map((item: any, index: number) => ({
          id: String(item?.id || `edm-${index + 1}`).slice(0, 64),
          fields: stringArray(item?.fields).slice(0, 64).map((value) => value.slice(0, 512)),
          minFieldMatches: Math.min(Math.max(Number(item?.minFieldMatches) || 2, 1), 64),
        }))
        : [],
      idmHashes: stringArray(contentSource?.idmHashes)
        .map((value) => value.toLowerCase()).filter((value) => /^[a-f0-9]{64}$/.test(value)).slice(0, 10000),
      labels: Array.isArray(contentSource?.labels)
        ? contentSource.labels.slice(0, 32).map((item: any, index: number) => ({
          id: String(item?.id || `label-${index + 1}`).slice(0, 64),
          name: String(item?.name || item?.id || `Label ${index + 1}`).slice(0, 128),
          level: Math.min(Math.max(Number(item?.level) || 1, 1), 10),
          patterns: stringArray(item?.patterns).slice(0, 256).map((value) => value.slice(0, 256)),
          minMatches: Math.min(Math.max(Number(item?.minMatches) || 1, 1), 1000),
        }))
        : [],
    },
  }

  for (const field of Object.keys(STRING_RULE_LIMITS)) {
    const sourceValue = field === 'fileExtensions'
      ? (source.fileExtensions || source.blockedExtensions)
      : source[field]
    normalized[field] = stringArray(sourceValue)
  }
  return normalized
}

// The EDR product keeps the kernel sensors and EDR response rules, but must not
// inherit any DLP enforcement from an older installation or a center payload.
export function toEdrRuntimePolicy(policy: any): any {
  const normalized = normalizePolicy(policy)
  const disabledEndpointControls = Object.fromEntries(
    Object.entries(normalized.endpointControls).map(([name, control]) => [name, {
      ...(control as Record<string, unknown>),
      enabled: false,
    }]),
  )
  const emptyRuleFields = Object.keys(STRING_RULE_LIMITS)
  const projected = {
    ...normalized,
    fileFilterEnabled: false,
    networkFilterEnabled: normalized.webProtection.enabled,
    auditEnabled: false,
    unifiedRules: [],
    endpointControls: disabledEndpointControls,
    applicationControl: {
      ...normalized.applicationControl,
      enabled: false,
      imNetworkFallbackBlock: false,
      cloudNetworkFallbackBlock: false,
    },
    fileActions: Object.fromEntries(Object.keys(normalized.fileActions).map((name) => [name, 'none'])),
    networkActions: Object.fromEntries(Object.keys(normalized.networkActions).map((name) => [name, 'none'])),
    blockedPorts: [],
    fileContentInspection: {
      ...normalized.fileContentInspection,
      enabled: false,
      failureMode: 'open',
      failureModeByChannel: Object.fromEntries(
        Object.keys(normalized.fileContentInspection.failureModeByChannel).map((name) => [name, 'log']),
      ),
      matchAction: 'log',
      keywords: [],
      regexPatterns: [],
      dictionaries: [],
      edmRecords: [],
      idmHashes: [],
      labels: [],
      ocr: { ...normalized.fileContentInspection.ocr, enabled: false },
    },
  }
  for (const field of emptyRuleFields) projected[field] = []
  projected.blockedDomains = normalized.webProtection.enabled ? normalized.webProtection.blockedDomains : []
  return projected
}

export function validatePolicy(policy: any): string[] {
  const normalized = normalizePolicy(policy)
  const errors: string[] = []
  const fileActionNames = ['create', 'write', 'read', 'delete', 'rename', 'vmwareInbound']
  const networkActionNames = ['http', 'https', 'ftp']
  const fileActionValues = new Set(['none', 'log', 'block', 'quarantine'])
  const networkActionValues = new Set(['none', 'log', 'block', 'redirect'])

  const rawGeneration = policy?.policyGeneration
  if (rawGeneration !== undefined &&
      (!Number.isInteger(Number(rawGeneration)) ||
       Number(rawGeneration) < 1 ||
       Number(rawGeneration) > 0xffffffff)) {
    errors.push('policyGeneration must be an unsigned 32-bit integer greater than zero')
  }
  errors.push(...validateUnifiedPolicyRules(policy?.unifiedRules))
  for (const pattern of normalized.fileContentInspection.regexPatterns) {
    try { new RegExp(pattern, 'iu') }
    catch { errors.push(`Invalid file content regular expression: ${pattern}`) }
  }
  if (normalized.fileContentInspection.ocr.enabled && normalized.fileContentInspection.ocr.languages.length === 0) {
    errors.push('OCR requires at least one supported language')
  }
  for (const dictionary of normalized.fileContentInspection.dictionaries) {
    if (dictionary.terms.length === 0) errors.push(`Dictionary has no terms: ${dictionary.id}`)
  }
  for (const record of normalized.fileContentInspection.edmRecords) {
    if (record.fields.length < record.minFieldMatches) errors.push(`EDM record threshold exceeds field count: ${record.id}`)
  }
  for (const label of normalized.fileContentInspection.labels) {
    if (label.patterns.length === 0) errors.push(`Classification label has no patterns: ${label.id}`)
  }
  for (const prefix of normalized.webProtection.blockedIpPrefixes) {
    const match = /^(.+?)(?:\/(\d{1,3}))?$/.exec(prefix)
    const family = match ? isIP(match[1]) : 0
    const bits = family === 4 ? 32 : family === 6 ? 128 : -1
    const length = match?.[2] === undefined ? bits : Number(match[2])
    if (bits < 0 || !Number.isInteger(length) || length < 0 || length > bits) {
      errors.push(`Invalid web protection IP prefix: ${prefix}`)
    }
  }

  for (const name of fileActionNames) {
    if (!fileActionValues.has(normalized.fileActions[name])) errors.push(`Invalid file action: ${name}`)
  }
  for (const name of networkActionNames) {
    if (!networkActionValues.has(normalized.networkActions[name])) errors.push(`Invalid network action: ${name}`)
  }

  for (const [field, limit] of Object.entries(STRING_RULE_LIMITS)) {
    const values = normalized[field] as string[]
    if (values.length > limit.maxItems) {
      errors.push(`${limit.label}最多允许 ${limit.maxItems} 条`)
    }
    values.forEach((value, index) => {
      if (value.includes('\0')) errors.push(`${limit.label}第 ${index + 1} 条包含 NUL 字符`)
      if (value.length > limit.maxChars) {
        errors.push(`${limit.label}第 ${index + 1} 条超过 ${limit.maxChars} 个字符`)
      }
    })
    if (new Set(values.map((value) => value.toLowerCase())).size !== values.length) {
      errors.push(`${limit.label}包含重复项`)
    }
  }

  const rawPorts = Array.isArray(policy?.blockedPorts) ? policy.blockedPorts : []
  if (rawPorts.length > 32) errors.push('阻断端口最多允许 32 条')
  rawPorts.forEach((value: unknown, index: number) => {
    const port = Number(value)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      errors.push(`阻断端口第 ${index + 1} 条必须是 1-65535 的整数`)
    }
  })
  if (new Set(normalized.blockedPorts).size !== normalized.blockedPorts.length) {
    errors.push('阻断端口包含重复项')
  }
  return errors
}

function writePolicy(policy: any): void {
  mkdirSync(getPolicyDirectory(), { recursive: true })
  const path = getPolicyPath()
  const temporaryPath = `${path}.tmp`
  writeFileSync(temporaryPath, JSON.stringify({ version: POLICY_DOCUMENT_VERSION, policy, updatedAt: new Date().toISOString() }, null, 2), 'utf8')
  renameSync(temporaryPath, path)
}

export function initializePolicyStore(): any {
  if (activePolicy) return activePolicy
  let loaded: any = null
  let loadedVersion = 0
  if (existsSync(getPolicyPath())) {
    try {
      const document = JSON.parse(readFileSync(getPolicyPath(), 'utf8'))
      if ([1, POLICY_DOCUMENT_VERSION].includes(document?.version) && document.policy) {
        loaded = document.policy
        loadedVersion = document.version
      }
    } catch {
      try {
        renameSync(getPolicyPath(), `${getPolicyPath()}.corrupt-${Date.now()}`)
      } catch {}
      loaded = null
    }
  }
  if (loaded && loadedVersion === 1) {
    const legacyProviders = stringArray(loaded.malwareProtection?.engine?.providers)
    if (legacyProviders.length === 0 || legacyProviders.every((provider) => ['amsi', 'defender'].includes(provider))) {
      loaded = {
        ...loaded,
        malwareProtection: {
          ...(loaded.malwareProtection || {}),
          engine: {
            ...(loaded.malwareProtection?.engine || {}),
            providers: ['clamav', 'yara_x'],
          },
        },
      }
    }
  }
  activePolicy = toEdrRuntimePolicy(loaded || getDefaultPolicy())
  writePolicy(activePolicy)
  return activePolicy
}

export function getPersistedPolicy(): any {
  return toEdrRuntimePolicy(activePolicy || initializePolicyStore())
}

export function persistPolicy(policy: any): any {
  const errors = validatePolicy(policy)
  if (errors.length > 0) throw new Error(errors.join('；'))
  activePolicy = toEdrRuntimePolicy(policy)
  writePolicy(activePolicy)
  return getPersistedPolicy()
}

export function persistPolicyFromSource(policy: any): { changed: boolean; policy: any } {
  const errors = validatePolicy(policy)
  if (errors.length > 0) throw new Error(errors.join('；'))
  const candidate = toEdrRuntimePolicy(policy)
  const current = getPersistedPolicy()
  if (candidate.policyGeneration < current.policyGeneration) {
    throw new Error(`POLICY_ROLLBACK_REJECTED:${candidate.policyGeneration}<${current.policyGeneration}`)
  }
  if (candidate.policyGeneration === current.policyGeneration) {
    if (JSON.stringify(candidate) !== JSON.stringify(current)) {
      throw new Error(`POLICY_GENERATION_CONFLICT:${candidate.policyGeneration}`)
    }
    return { changed: false, policy: current }
  }
  activePolicy = candidate
  writePolicy(activePolicy)
  return { changed: true, policy: getPersistedPolicy() }
}

export function preparePolicyUpdate(policy: any): any {
  const currentGeneration = toEdrRuntimePolicy(activePolicy || initializePolicyStore()).policyGeneration
  const requestedGeneration = Number(policy?.policyGeneration) || 0
  return toEdrRuntimePolicy({
    ...policy,
    policyGeneration: Math.max(currentGeneration + 1, requestedGeneration),
  })
}

export function toKernelPolicy(policy: any, edrPolicy?: { rules?: Array<{ id: string; enabled: boolean; mode: string; exceptions?: unknown[] }> }): any {
  const normalized = toEdrRuntimePolicy(policy)
  const reputationActive = normalized.webProtection.reputationExpiresAtMs === 0 ||
    normalized.webProtection.reputationExpiresAtMs > Date.now()
  const edrAction = (ruleId: string): 'none' | 'audit' | 'block' => {
    const rule = edrPolicy?.rules?.find((item) => item.id === ruleId)
    if (!rule?.enabled || rule.mode === 'disabled') return 'none'
    // Dynamic exceptions cannot be proven in an Ob callback until the Broker
    // registers an exact PID/create-time trust lease. Never over-block them.
    return rule.mode === 'block' && (!Array.isArray(rule.exceptions) || rule.exceptions.length === 0) ? 'block' : 'audit'
  }
  return {
    policyGeneration: normalized.policyGeneration,
    fileFilterEnabled: normalized.fileFilterEnabled,
    networkFilterEnabled: normalized.networkFilterEnabled,
    auditEnabled: normalized.auditEnabled,
    fileActions: normalized.fileActions,
    fileContentInspection: normalized.fileContentInspection,
    endpointControls: normalized.endpointControls,
    applicationControl: normalized.applicationControl,
    httpsInspection: normalized.httpsInspection,
    networkActions: normalized.networkActions,
    processWhitelist: normalized.processWhitelist,
    blockedExtensions: normalized.fileExtensions,
    blockedProcesses: normalized.processBlacklist,
    processBlacklist: normalized.processBlacklist,
    blockedPorts: normalized.blockedPorts,
    blockedDomains: reputationActive ? normalized.blockedDomains : [],
    blockedIpPrefixes: reputationActive ? normalized.webProtection.blockedIpPrefixes : [],
    quicMode: normalized.webProtection.quicMode,
    blockedUrls: normalized.blockedUrls,
    blockedFtpCommands: normalized.blockedFtpCommands,
    blockedFtpPaths: normalized.blockedFtpPaths,
    blockedFtpContentPatterns: normalized.blockedFtpContentPatterns,
    blockedHttpHeaders: normalized.blockedHttpHeaders,
    blockedHttpTrailers: normalized.blockedHttpTrailers,
    blockedHttpBodyPatterns: normalized.blockedHttpBodyPatterns,
    blockedJsonKeys: normalized.blockedJsonKeys,
    blockedJsonPaths: normalized.blockedJsonPaths,
    blockedJsonValues: normalized.blockedJsonValues,
    edrRuleActions: {
      memoryInjection: edrAction('EDR-MEM-001'),
      credentialProcess: edrAction('EDR-CRED-001'),
      credentialStore: edrAction('EDR-CRED-002'),
      persistenceService: edrAction('EDR-PERSIST-001'),
      persistenceLogon: edrAction('EDR-PERSIST-002'),
      persistenceHijack: edrAction('EDR-PERSIST-003'),
      tamper: edrAction('EDR-DEF-001'),
      driverLoad: edrAction('EDR-DRV-001'),
      recoveryInhibition: edrAction('EDR-RANSOM-002'),
    },
  }
}

export function transformNativePolicy(nativePolicy: any): any {
  return normalizePolicy({
    ...nativePolicy,
    fileExtensions: nativePolicy?.fileExtensions || nativePolicy?.blockedExtensions || [],
  })
}

function normalizeKernelEdrActions(actions: any): Record<string, string> {
  const normalized: Record<string, string> = {}
  for (const key of Object.keys(actions || {}).sort()) {
    const value = String(actions[key] || '').toLowerCase()
    normalized[key] = value === 'allow' || value === 'none'
      ? 'none'
      : value === 'audit' || value === 'log'
        ? 'audit'
        : value
  }
  return normalized
}

export function getPolicyReadbackDifferences(requested: any, applied: any): string[] {
  const requestedPolicy = toEdrRuntimePolicy(requested)
  const requestedKernelPolicy = toKernelPolicy(requestedPolicy)
  const appliedPolicy = normalizePolicy(applied)
  const differences: string[] = []
  for (const field of Object.keys(STRING_RULE_LIMITS)) {
    const left = ((field === 'blockedDomains' ? requestedKernelPolicy[field] : requestedPolicy[field]) || [])
      .map((value: unknown) => String(value).toLowerCase())
    const right = (appliedPolicy[field] || []).map((value: unknown) => String(value).toLowerCase())
    if (JSON.stringify(left) !== JSON.stringify(right)) differences.push(field)
  }
  if (JSON.stringify(requestedPolicy.blockedPorts) !== JSON.stringify(appliedPolicy.blockedPorts)) {
    differences.push('blockedPorts')
  }
  if (JSON.stringify(requestedKernelPolicy.blockedIpPrefixes) !== JSON.stringify(appliedPolicy.webProtection.blockedIpPrefixes)) {
    differences.push('blockedIpPrefixes')
  }
  if (requestedPolicy.webProtection.quicMode !== appliedPolicy.webProtection.quicMode) differences.push('quicMode')
  for (const field of ['fileFilterEnabled', 'networkFilterEnabled', 'auditEnabled']) {
    if (requestedPolicy[field] !== appliedPolicy[field]) differences.push(field)
  }
  if (requestedPolicy.policyGeneration !== appliedPolicy.policyGeneration) {
    differences.push('policyGeneration')
  }
  if (JSON.stringify(requestedPolicy.fileActions) !== JSON.stringify(appliedPolicy.fileActions)) {
    differences.push('fileActions')
  }
  if (JSON.stringify(requestedPolicy.networkActions) !== JSON.stringify(appliedPolicy.networkActions)) {
    differences.push('networkActions')
  }
  const requestedContentKernel = {
    enabled: requestedPolicy.fileContentInspection.enabled,
    brokerTimeoutSeconds: requestedPolicy.fileContentInspection.brokerTimeoutSeconds,
    failureModeByChannel: requestedPolicy.fileContentInspection.failureModeByChannel,
  }
  const appliedContentKernel = {
    enabled: appliedPolicy.fileContentInspection.enabled,
    brokerTimeoutSeconds: appliedPolicy.fileContentInspection.brokerTimeoutSeconds,
    failureModeByChannel: appliedPolicy.fileContentInspection.failureModeByChannel,
  }
  if (JSON.stringify(requestedContentKernel) !== JSON.stringify(appliedContentKernel)) {
    differences.push('fileContentInspection')
  }
  return differences
}

export function applyPolicyToKernel(addon: any, policy: any, edrPolicy?: { rules?: Array<{ id: string; enabled: boolean; mode: string; exceptions?: unknown[] }> }) {
  const errors = validatePolicy(policy)
  if (errors.length > 0) return { success: false, error: errors.join('；') }
  const kernelPolicy = toKernelPolicy(policy, edrPolicy)
  if (!addon?.dlp?.policy_manager?.setPolicy?.(kernelPolicy)) {
    return { success: false, error: 'kernel rejected policy update' }
  }
  const nativePolicy = addon.dlp.policy_manager.getPolicy?.()
  if (!nativePolicy) {
    return { success: false, error: 'policy write succeeded but kernel readback failed' }
  }
  const appliedPolicy = transformNativePolicy(nativePolicy)
  const differences = getPolicyReadbackDifferences(policy, appliedPolicy)
  const dlpReadbackMismatch = differences.filter((field) =>
    field !== 'policyGeneration')
  if (dlpReadbackMismatch.length > 0) {
    return {
      success: false,
      error: `kernel DLP disable readback mismatch: ${dlpReadbackMismatch.join(',')}`,
    }
  }
  const requestedEdrActions = normalizeKernelEdrActions(kernelPolicy.edrRuleActions)
  const appliedEdrActions = normalizeKernelEdrActions(nativePolicy.edrRuleActions)
  if (JSON.stringify(appliedEdrActions) !== JSON.stringify(requestedEdrActions)) {
    return {
      success: false,
      error: `kernel EDR policy readback mismatch: requested=${JSON.stringify(requestedEdrActions)} applied=${JSON.stringify(appliedEdrActions)}`,
    }
  }
  return {
    success: true,
    policy: appliedPolicy,
    differences,
  }
}

export function getPolicyStoreInfo() {
  return { path: getPolicyPath(), initialized: !!activePolicy }
}
