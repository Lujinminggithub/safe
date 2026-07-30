import { defineStore } from 'pinia'
import { ref } from 'vue'

export interface DlpStatus {
  driverLoaded: boolean
  fileFilterActive: boolean
  networkFilterActive: boolean
  lastError: string | number | null
}

export interface DlpPolicy {
  policyGeneration?: number
  fileFilterEnabled: boolean
  networkFilterEnabled: boolean
  auditEnabled: boolean
  unifiedRules: any[]
  endpointControls: {
    usb: { enabled: boolean; blockUnlisted: boolean; allowedInstanceIds: string[]; allowedVidPids: string[]; allowedSerialNumbers: string[] }
    print: { enabled: boolean; blockedPrinterNames: string[]; blockedDocumentPatterns: string[]; inspectDocumentFiles: boolean; blockWhenContentUnavailable: boolean }
    clipboard: { enabled: boolean; blockedTextPatterns: string[]; inspectFiles: boolean; blockImages: boolean; blockFiles: boolean }
    screenshot: { enabled: boolean; block: boolean }
    registry: { enabled: boolean; targets: Array<{ path: string; valueName: string; action: 'audit' | 'block' }> }
  }
  applicationControl: {
    enabled: boolean
    imProcessNames: string[]
    imTrustedPublishers: string[]
    cloudProcessNames: string[]
    cloudTrustedPublishers: string[]
    syncDirectories: string[]
    autoDiscoverSyncDirectories: boolean
    imNetworkFallbackBlock: boolean
    cloudNetworkFallbackBlock: boolean
  }
  httpsInspection: { compatibilityMode: 'strict' | 'explicit-bypass'; bypassDomains: string[]; bypassProcessNames: string[] }
  fileActions: Record<string, string>
  networkActions: Record<string, string>
  processWhitelist: string[]
  processBlacklist: string[]
  blockedPorts: number[]
  blockedDomains: string[]
  blockedUrls: string[]
  blockedFtpCommands: string[]
  blockedFtpPaths: string[]
  blockedFtpContentPatterns: string[]
  blockedHttpHeaders: string[]
  blockedHttpTrailers: string[]
  blockedHttpBodyPatterns: string[]
  blockedJsonKeys: string[]
  blockedJsonPaths: string[]
  blockedJsonValues: string[]
  fileExtensions: string[]
  fileContentInspection: {
    enabled: boolean
    maxBytes: number
    timeoutMs: number
    verdictTtlSeconds: number
    failureMode: 'open' | 'closed'
    failureModeByChannel: Record<'local' | 'vmware' | 'networkShare' | 'removable' | 'im' | 'cloudDrive', 'log' | 'block'>
    brokerTimeoutSeconds: number
    matchAction: 'log' | 'block' | 'quarantine'
    keywords: string[]
    regexPatterns: string[]
    limits: {
      maxSourceBytes: number
      maxExpandedBytes: number
      maxExtractedTextChars: number
      maxArchiveEntries: number
      maxArchiveDepth: number
      maxCompressionRatio: number
      maxPdfPages: number
      maxImageBytes: number
    }
    ocr: { enabled: boolean; languages: string[]; minConfidence: number }
    dictionaries: Array<{ id: string; name: string; terms: string[]; minMatches: number }>
    edmRecords: Array<{ id: string; fields: string[]; minFieldMatches: number }>
    idmHashes: string[]
    labels: Array<{ id: string; name: string; level: number; patterns: string[]; minMatches: number }>
  }
}

export const useDlpStore = defineStore('dlp', () => {
  const status = ref<DlpStatus>({
    driverLoaded: false,
    fileFilterActive: false,
    networkFilterActive: false,
    lastError: null
  })
  const policy = ref<DlpPolicy>({
    fileFilterEnabled: true,
    networkFilterEnabled: true,
    auditEnabled: true,
    unifiedRules: [],
    endpointControls: {
      usb: { enabled: false, blockUnlisted: false, allowedInstanceIds: [], allowedVidPids: [], allowedSerialNumbers: [] },
      print: { enabled: false, blockedPrinterNames: [], blockedDocumentPatterns: [], inspectDocumentFiles: true, blockWhenContentUnavailable: false },
      clipboard: { enabled: false, blockedTextPatterns: [], inspectFiles: true, blockImages: false, blockFiles: false },
      screenshot: { enabled: false, block: false },
      registry: { enabled: false, targets: [] },
    },
    applicationControl: {
      enabled: true,
      imProcessNames: ['WeChat.exe', 'Weixin.exe', 'QQ.exe', 'QQNT.exe'],
      imTrustedPublishers: ['Tencent'],
      cloudProcessNames: ['BaiduNetdisk.exe', 'OneDrive.exe', 'Dropbox.exe', 'iCloudDrive.exe'],
      cloudTrustedPublishers: ['Microsoft Corporation', 'Dropbox, Inc.', 'Apple Inc.', 'Beijing Baidu Netcom Science Technology'],
      syncDirectories: [],
      autoDiscoverSyncDirectories: true,
      imNetworkFallbackBlock: false,
      cloudNetworkFallbackBlock: false,
    },
    httpsInspection: { compatibilityMode: 'strict', bypassDomains: [], bypassProcessNames: [] },
    fileActions: { create: 'log', write: 'log', read: 'none', delete: 'log', rename: 'log', vmwareInbound: 'log' },
    networkActions: { http: 'log', https: 'log', ftp: 'log' },
    processWhitelist: [],
    processBlacklist: [],
    blockedPorts: [],
    blockedDomains: [],
    blockedUrls: [],
    blockedFtpCommands: [],
    blockedFtpPaths: [],
    blockedFtpContentPatterns: [],
    blockedHttpHeaders: [],
    blockedHttpTrailers: [],
    blockedHttpBodyPatterns: [],
    blockedJsonKeys: [],
    blockedJsonPaths: [],
    blockedJsonValues: [],
    fileExtensions: ['.exe', '.dll', '.docx', '.xlsx', '.pdf', '.zip'],
    fileContentInspection: {
      enabled: true,
      maxBytes: 8388608,
      timeoutMs: 30000,
      verdictTtlSeconds: 300,
      failureMode: 'closed',
      failureModeByChannel: {
        local: 'log',
        vmware: 'block',
        networkShare: 'block',
        removable: 'block',
        im: 'block',
        cloudDrive: 'block',
      },
      brokerTimeoutSeconds: 5,
      matchAction: 'block',
      keywords: [],
      regexPatterns: [],
      limits: {
        maxSourceBytes: 33554432,
        maxExpandedBytes: 67108864,
        maxExtractedTextChars: 2097152,
        maxArchiveEntries: 256,
        maxArchiveDepth: 2,
        maxCompressionRatio: 100,
        maxPdfPages: 50,
        maxImageBytes: 16777216,
      },
      ocr: { enabled: true, languages: ['eng', 'chi_sim'], minConfidence: 50 },
      dictionaries: [],
      edmRecords: [],
      idmHashes: [],
      labels: [],
    },
  })
  const loading = ref(false)
  const operationPending = ref(false)

  const statusText = ref('未连接')

  async function loadStatus() {
    loading.value = true
    try {
      const s = await window.saferAPI.dlp.getStatus()
      status.value = {
        driverLoaded: !!s?.driverLoaded,
        fileFilterActive: !!s?.fileFilterActive,
        networkFilterActive: !!s?.networkFilterActive,
        lastError: s?.lastError || null
      }
      updateStatusText()
    } catch (error: any) {
      status.value = {
        driverLoaded: false,
        fileFilterActive: false,
        networkFilterActive: false,
        lastError: error?.message || '无法读取驱动状态'
      }
      updateStatusText()
    } finally {
      loading.value = false
    }
  }

  async function loadPolicy() {
    const loaded = await window.saferAPI.dlp.getPolicy()
    applyLoadedPolicy(loaded)
  }

  function applyLoadedPolicy(loaded: any) {
    if (!loaded || typeof loaded !== 'object') return
    policy.value = {
      ...policy.value,
      ...loaded,
      unifiedRules: Array.isArray(loaded.unifiedRules) ? loaded.unifiedRules : [],
      endpointControls: {
        ...policy.value.endpointControls,
        ...(loaded.endpointControls || {}),
        usb: { ...policy.value.endpointControls.usb, ...(loaded.endpointControls?.usb || {}) },
        print: { ...policy.value.endpointControls.print, ...(loaded.endpointControls?.print || {}) },
        clipboard: { ...policy.value.endpointControls.clipboard, ...(loaded.endpointControls?.clipboard || {}) },
        screenshot: { ...policy.value.endpointControls.screenshot, ...(loaded.endpointControls?.screenshot || {}) },
        registry: { ...policy.value.endpointControls.registry, ...(loaded.endpointControls?.registry || {}) },
      },
      applicationControl: { ...policy.value.applicationControl, ...(loaded.applicationControl || {}) },
      httpsInspection: { ...policy.value.httpsInspection, ...(loaded.httpsInspection || {}) },
      fileActions: { ...policy.value.fileActions, ...(loaded.fileActions || {}) },
      networkActions: { ...policy.value.networkActions, ...(loaded.networkActions || {}) },
      fileContentInspection: {
        ...policy.value.fileContentInspection,
        ...(loaded.fileContentInspection || {}),
        keywords: Array.isArray(loaded.fileContentInspection?.keywords) ? loaded.fileContentInspection.keywords : [],
        regexPatterns: Array.isArray(loaded.fileContentInspection?.regexPatterns) ? loaded.fileContentInspection.regexPatterns : [],
        limits: {
          ...policy.value.fileContentInspection.limits,
          ...(loaded.fileContentInspection?.limits || {}),
        },
        ocr: {
          ...policy.value.fileContentInspection.ocr,
          ...(loaded.fileContentInspection?.ocr || {}),
          languages: Array.isArray(loaded.fileContentInspection?.ocr?.languages) ? loaded.fileContentInspection.ocr.languages : ['eng', 'chi_sim'],
        },
        dictionaries: Array.isArray(loaded.fileContentInspection?.dictionaries) ? loaded.fileContentInspection.dictionaries : [],
        edmRecords: Array.isArray(loaded.fileContentInspection?.edmRecords) ? loaded.fileContentInspection.edmRecords : [],
        idmHashes: Array.isArray(loaded.fileContentInspection?.idmHashes) ? loaded.fileContentInspection.idmHashes : [],
        labels: Array.isArray(loaded.fileContentInspection?.labels) ? loaded.fileContentInspection.labels : [],
        failureModeByChannel: {
          ...policy.value.fileContentInspection.failureModeByChannel,
          ...(loaded.fileContentInspection?.failureModeByChannel || {}),
        },
      },
      processWhitelist: Array.isArray(loaded.processWhitelist) ? loaded.processWhitelist : [],
      processBlacklist: Array.isArray(loaded.processBlacklist) ? loaded.processBlacklist : [],
      blockedPorts: Array.isArray(loaded.blockedPorts) ? loaded.blockedPorts : [],
      blockedDomains: Array.isArray(loaded.blockedDomains) ? loaded.blockedDomains : [],
      blockedUrls: Array.isArray(loaded.blockedUrls) ? loaded.blockedUrls : [],
      blockedFtpCommands: Array.isArray(loaded.blockedFtpCommands) ? loaded.blockedFtpCommands : [],
      blockedFtpPaths: Array.isArray(loaded.blockedFtpPaths) ? loaded.blockedFtpPaths : [],
      blockedFtpContentPatterns: Array.isArray(loaded.blockedFtpContentPatterns) ? loaded.blockedFtpContentPatterns : [],
      blockedHttpHeaders: Array.isArray(loaded.blockedHttpHeaders) ? loaded.blockedHttpHeaders : [],
      blockedHttpTrailers: Array.isArray(loaded.blockedHttpTrailers) ? loaded.blockedHttpTrailers : [],
      blockedHttpBodyPatterns: Array.isArray(loaded.blockedHttpBodyPatterns) ? loaded.blockedHttpBodyPatterns : [],
      blockedJsonKeys: Array.isArray(loaded.blockedJsonKeys) ? loaded.blockedJsonKeys : [],
      blockedJsonPaths: Array.isArray(loaded.blockedJsonPaths) ? loaded.blockedJsonPaths : [],
      blockedJsonValues: Array.isArray(loaded.blockedJsonValues) ? loaded.blockedJsonValues : [],
      fileExtensions: Array.isArray(loaded.fileExtensions) ? loaded.fileExtensions : policy.value.fileExtensions
    }
  }

  // 定时刷新驱动状态：即使驱动是被外部（如 fltmc）加载/卸载的，UI 也能实时反映
  let pollTimer: ReturnType<typeof setInterval> | null = null
  function startAutoRefresh(intervalMs = 3000) {
    if (pollTimer) return
    void loadStatus()
    pollTimer = setInterval(() => { void loadStatus() }, intervalMs)
  }
  function stopAutoRefresh() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null }
  }

  async function loadDriver() {
    operationPending.value = true
    try {
      const result = await window.saferAPI.dlp.loadDriver()
      if (result.success) {
        await loadStatus()
      }
      return result
    } finally {
      operationPending.value = false
    }
  }

  async function unloadDriver() {
    operationPending.value = true
    try {
      const result = await window.saferAPI.dlp.unloadDriver()
      await loadStatus()
      return result
    } finally {
      operationPending.value = false
    }
  }

  async function savePolicy(newPolicy: DlpPolicy) {
    // Pinia makes nested policy collections reactive proxies. Electron IPC
    // cannot structured-clone those proxies, so construct a plain DTO here.
    const policyDto: DlpPolicy = {
      fileFilterEnabled: newPolicy.fileFilterEnabled !== false,
      networkFilterEnabled: newPolicy.networkFilterEnabled !== false,
      auditEnabled: newPolicy.auditEnabled !== false,
      unifiedRules: JSON.parse(JSON.stringify(newPolicy.unifiedRules || [])),
      endpointControls: JSON.parse(JSON.stringify(newPolicy.endpointControls)),
      applicationControl: JSON.parse(JSON.stringify(newPolicy.applicationControl)),
      httpsInspection: JSON.parse(JSON.stringify(newPolicy.httpsInspection)),
      fileActions: { ...newPolicy.fileActions },
      networkActions: { ...newPolicy.networkActions },
      processWhitelist: [...newPolicy.processWhitelist],
      processBlacklist: [...newPolicy.processBlacklist],
      blockedPorts: [...newPolicy.blockedPorts],
      blockedDomains: [...newPolicy.blockedDomains],
      blockedUrls: [...newPolicy.blockedUrls],
      blockedFtpCommands: [...newPolicy.blockedFtpCommands],
      blockedFtpPaths: [...newPolicy.blockedFtpPaths],
      blockedFtpContentPatterns: [...newPolicy.blockedFtpContentPatterns],
      blockedHttpHeaders: [...newPolicy.blockedHttpHeaders],
      blockedHttpTrailers: [...newPolicy.blockedHttpTrailers],
      blockedHttpBodyPatterns: [...newPolicy.blockedHttpBodyPatterns],
      blockedJsonKeys: [...newPolicy.blockedJsonKeys],
      blockedJsonPaths: [...newPolicy.blockedJsonPaths],
      blockedJsonValues: [...newPolicy.blockedJsonValues],
      fileExtensions: [...newPolicy.fileExtensions],
      fileContentInspection: {
        ...newPolicy.fileContentInspection,
        keywords: [...newPolicy.fileContentInspection.keywords],
        regexPatterns: [...newPolicy.fileContentInspection.regexPatterns],
        failureModeByChannel: { ...newPolicy.fileContentInspection.failureModeByChannel },
      },
    }
    // contextBridge clones arguments before the preload implementation runs.
    // Remove every nested Vue proxy while still in the renderer context.
    const ipcPolicy = JSON.parse(JSON.stringify(policyDto)) as DlpPolicy
    const result = await window.saferAPI.dlp.setPolicy(ipcPolicy)
    if (result?.success) {
      applyLoadedPolicy(result.policy || policyDto)
    }
    return result
  }

  function updateStatusText() {
    if (!status.value.driverLoaded) {
      statusText.value = '驱动未加载'
    } else if (status.value.lastError) {
      statusText.value = `错误: ${status.value.lastError}`
    } else if (status.value.fileFilterActive && status.value.networkFilterActive) {
      statusText.value = '全部防护中'
    } else if (status.value.fileFilterActive) {
      statusText.value = '文件防护中'
    } else if (status.value.networkFilterActive) {
      statusText.value = '网络防护中'
    } else {
      statusText.value = '防护已停止'
    }
  }

  return {
    status, policy, loading, operationPending, statusText,
    loadStatus, loadPolicy, loadDriver, unloadDriver, savePolicy,
    startAutoRefresh, stopAutoRefresh
  }
})
