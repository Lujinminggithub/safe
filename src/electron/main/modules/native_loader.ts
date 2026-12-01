/**
 * native_loader.ts - 原生 N-API 插件加载器
 *
 * 负责动态加载 personal_safer.node 插件，
 * 插件不可用时返回明确错误，由调用方显示“数据源不可用”。
 */

import { join } from 'path'
import { existsSync } from 'fs'
import { isPackagedRuntime, runtimeResourcesPath } from './runtime'
import type { EdrLocalSensorSnapshot } from './edr_local_sensors'

// 原生插件的导出接口
export interface NativeAddon {
  debugLog?: (moduleName: string, message: string) => void
  client_autostart?: {
    register: (input: { executablePath: string; arguments: string }) => { success: boolean; win32Error: number }
    remove: () => { success: boolean; win32Error: number }
  }
  disk_cleanup?: {
    resolveActiveUserRoots: () => { localAppData: string; roamingAppData: string; windowsDirectory: string }
  }
  device_identity?: {
    ensureKey: (keyName: string) => { keyId: string; publicKeySpki: Buffer; nonExportable: boolean }
    signDigest: (keyId: string, digest: Buffer) => Buffer
    installCertificate: (keyId: string, certificatePem: string) => boolean
  }
  management_transport?: {
    request: (input: {
      url: string
      method: 'GET' | 'POST'
      headers: Record<string, string>
      body: Buffer
      certificateFingerprintSha256: string
      serverTrustAnchorSha256: string
      timeoutMs: number
      rejectUnauthorized: true
    }) => Promise<{ statusCode: number; headers: Record<string, string>; body: Buffer }>
  }
  im_text?: {
    cache: {
      create: (input: { sessionId: number; userSid: string; capacity: number }) => {
        mappingName: string; nonce: string
      }
      publish: (verdict: import('./im_text_protocol').ImTextVerdict) => boolean
      remove: (processId: number, processCreateTimeMs: number) => boolean
      close: () => void
    }
    hook: {
      install: (input: {
        hookDllPath: string; mappingName: string; nonce: string; sessionId: number
        processId: number; processCreateTimeMs: number; uiThreadId: number
        topLevelWindow: string; editorWindow: string; sendWindow: string
        editorRuntimeId: string; policyGeneration: number; sendCommandId: number
      }) => { success: boolean; win32Error: number; hookId?: string }
      setContext: (hookId: string, input: {
        contentRevision: number; contentSha256: string; policyGeneration?: number
      }) => boolean
      remove: (hookId: string) => { success: boolean; win32Error: number }
      status: () => Array<{
        hookId: string; processId: number; processCreateTimeMs: number
        uiThreadId: number; active: boolean
      }>
    }
    uia: {
      discover: (input: {
        processId: number; processCreateTimeMs: number
        descriptor: { topLevelWindow: string; editorWindow: string; sendWindow: string }
      }) => any
      snapshot: (editor: any) => { state: 'active' | 'unsupported'; text?: string; runtimeId?: string; errorCode?: string }
      watch: (editor: any, callback: (event: { event: 'valueChanged' }) => void) => string | null
      unwatch: (watchId: string) => boolean
    }
  }
  monitor: {
    getCpuUsage: () => any
    getMemoryInfo: () => any
    getNetworkInfo: () => any
    getDiskInfo: () => any
    watchKey: (key: string) => any
    unwatchKey: () => any
    readEvents: (limit?: number) => any[]
  }
  dlp: {
    kernel_comm: {
      connect: () => any
      disconnect: () => any
      getConnectionState: () => {
        connected: boolean
        canControl: boolean
        lastErrorCode: number
        lastErrorStage: string
        lastError: string
      }
      sendIoctl: (code: number, data: string) => any
      getDriverStatus: () => any
      getProtectionChallenge: (scope: {
        ttlSeconds: number
        operation: 'driver_unload' | 'product_uninstall' | 'product_repair'
        target: 'PersonalSafer'
        policyGeneration: number
      }) => any
      unlockProtection: (ticket: Buffer, signature: Buffer) => boolean
      relockProtection: () => boolean
      getProtectionState: () => any
      setProtectionList: (config: { enabled?: boolean; paths?: string[]; processIds?: number[]; processImages?: string[] }) => boolean
      setProtectionMaintenanceMode: (enabled: boolean) => boolean
      initializeProtection: () => boolean
      submitFileVerdict: (verdict: {
        fileName: string
        policyGeneration: number
        action: 'allow' | 'log' | 'block' | 'quarantine'
        ttlSeconds?: number
      }) => boolean
      sendContentHeartbeat: (policyGeneration: number) => boolean
      waitForEvents: (timeoutMs?: number) => Promise<any>
      setQuarantineConfig: (config: any) => any
      getQuarantineConfig: () => any
      setRedirectConfig: (config: any) => any
      queryRedirectDestination: (query: any) => any
      lookupConnectionProcess: (connection: any) => any
      normalizeFilePath: (path: string) => string
      readFileEvent: () => any
      readFileEventRaw: () => Buffer | null
      readFileEventsBatch: () => any
      readNetEvent: () => any
      readNetEventRaw: () => Buffer | null
      readNetEventsBatch: () => any
    }
    driver_loader: {
      load: (sysPath?: string) => any
      unload: () => any
      isLoaded: () => any
      getLoadState: () => {
        loaded: boolean
        filterManagerLoaded: boolean
        serviceRunning: boolean
        deviceReachable: boolean
      }
    }
    file_filter_handler: {
      handleEvent: (...args: any[]) => any
      setPolicy: (policy: any) => any
    }
    net_filter_handler: {
      handleEvent: (...args: any[]) => any
      setPolicy: (policy: any) => any
    }
    policy_manager: {
      getPolicy: () => any
      setPolicy: (policy: any) => any
      reloadPolicy: () => any
    }
    identity_resolver?: {
      resolveProcess: (processId: number, expectedCreateTimeMs?: number) => any
      resolveFile: (path: string) => any
      resolveSidName: (sid: string) => any
    }
    endpoint_control?: {
      enumerateUsbStorageDevices: () => any[]
      setUsbDeviceEnabled: (instanceId: string, enabled: boolean) => { success: boolean; configManagerResult: number; win32Error: number }
      getClipboardSnapshot: () => { available: boolean; sequence: number; ownerProcessId: number; text?: string; files: string[]; hasImage: boolean; formats: number[]; errorCode?: number }
      clearClipboardIfCurrent: (sequence: number) => boolean
      enumeratePrintJobs: () => any[]
      cancelPrintJob: (printerName: string, jobId: number) => boolean
      getForegroundProcessId: () => number
    }
  }
  edr?: {
    usn_journal?: {
      enumerateFixedVolumes: () => string[]
      readChanges: (input: { volume: string; journalId: string; nextUsn: string; maxRecords: number }) => {
        available: boolean
        reset: boolean
        win32Error: number
        details: string
        journalId: string
        nextUsn: string
        records: Array<{ path: string; usn: string; reason: number }>
        truncated?: boolean
      }
    }
    malware_engine?: {
      health: () => import('./malware_types').MalwareEngineHealth
      scanBuffer: (buffer: Buffer, contentName?: string) => import('./malware_types').MalwareScanResult
      scanFile: (path: string) => import('./malware_types').MalwareScanResult
    }
    local_sensor?: {
      captureSnapshot: (options?: { includeRecoveryBlobs?: boolean }) => Promise<EdrLocalSensorSnapshot>
      captureSnapshotSync: (options?: { includeRecoveryBlobs?: boolean }) => EdrLocalSensorSnapshot
      sealBaselineKey: (value: Buffer) => Buffer
      unsealBaselineKey: (value: Buffer) => Buffer
    }
    process_sensor?: {
      enumerateProcesses: () => Array<{
        pid: number
        parentPid: number
        createTimeMs: number
        imagePath: string
        processName: string
        available: boolean
        errorCode: number
      }>
    }
    response_executor?: {
      executeProcessAction: (input: {
        action: 'suspend' | 'resume' | 'terminate'
        targets: Array<{ pid: number; createTimeMs: number }>
        deadlineMs: number
      }) => Promise<{
        success: boolean
        results: Array<{ pid: number; matched: boolean; win32Error: number }>
      }>
      rollbackPersistence: (input: { encryptedBlob: Buffer }) => Promise<{
        success: boolean
        digest: string
        win32Error: number
      }>
    }
    response_channel?: {
      setNetworkIsolation: (input: {
        generation: number
        enabled: boolean
        policyGeneration: number
        endpoints: Array<{ addressFamily: 4 | 6; protocol: 6 | 17; port: number; address: string }>
      }) => boolean
      getNetworkIsolation: () => { generation: string; enabled: boolean; endpointCount: number; policyGeneration: number }
      setProcessContainment: (input: {
        generation: number
        policyGeneration: number
        expiresAtMs: number
        targets: Array<{ pid: number; createTimeMs: number }>
      }) => boolean
      getProcessContainment: () => { generation: string; policyGeneration: number; targetCount: number; expiresAtMs: string }
    }
    event_reader?: {
      decodeEventPayload: (payload: Buffer) => {
        records: Array<Record<string, unknown>>
        unknownRecordCount: number
      }
      readEventBatch: () => {
        available: boolean
        errorCode: number
        events: Array<{
          type: number
          priority: number
          outcome: number
          flags: number
          sequence: string
          monotonicTime100ns: string
          wallClockTime100ns: string
          processCreateTime100ns: string
          processId: number
          parentProcessId: number
          policyGeneration: number
          bootIdHash: string
          records: Array<Record<string, unknown>>
          unknownRecordCount: number
        }>
      }
      getQueueStats: () => {
        available: boolean
        errorCode: number
        criticalDepth?: number
        criticalCapacity?: number
        criticalDropped?: string
        criticalHighWater?: number
        normalDepth?: number
        normalCapacity?: number
        normalDropped?: string
        normalHighWater?: number
        lastSequence?: string
      }
    }
  }
  audit: {
    file_audit: {
      logEvent: (...args: any[]) => any
      queryLogs: (filters?: any) => any
      clearLogs: () => any
    }
    net_audit: {
      logEvent: (...args: any[]) => any
      queryLogs: (filters?: any) => any
      clearLogs: () => any
    }
  }
}

// 插件加载状态
export interface AddonLoadResult {
  success: boolean
  error?: string
}

// 缓存已加载的插件
let cachedAddon: NativeAddon | null = null
let loadAttempted = false

/**
 * 获取原生插件的 .node 文件路径
 */
function getAddonPath(): string | null {
  let relativePath: string

  if (isPackagedRuntime()) {
    // 打包后：addon 位于 app.asar 解压目录的 native/ 下
    relativePath = join(runtimeResourcesPath(), 'native', 'personal_safer.node')
  } else {
    // 开发环境：addon 编译产物位于 src/native/build/Release/
    // __dirname 运行时为 src/electron/dist-electron/main
    relativePath = join(__dirname, '..', '..', '..', 'native', 'build', 'Release', 'personal_safer.node')
  }

  if (existsSync(relativePath)) {
    return relativePath
  }

  // 尝试其他可能的构建输出路径
  const alternativePaths = [
    join(__dirname, '..', '..', '..', 'native', 'build', 'Debug', 'personal_safer.node'),
    join(__dirname, 'personal_safer.node'),
  ]

  for (const altPath of alternativePaths) {
    if (existsSync(altPath)) {
      return altPath
    }
  }

  return null
}

/**
 * 加载原生插件
 * 使用 require() 动态加载 .node 文件
 */
function loadAddon(): AddonLoadResult {
  if (loadAttempted) {
    // 已经尝试过加载且失败了，直接返回缓存结果
    return cachedAddon
      ? { success: true }
      : { success: false, error: '插件加载失败，之前已尝试过' }
  }

  loadAttempted = true

  try {
    const addonPath = getAddonPath()
    if (!addonPath) {
      return {
        success: false,
        error: '未找到 personal_safer.node 文件',
      }
    }

    // 动态加载 .node 原生插件
    const addon = require(addonPath) as NativeAddon
    cachedAddon = addon

    return { success: true }
  } catch (err: any) {
    const errorMessage = err?.message || String(err)
    console.warn('[NativeLoader] 原生插件加载失败，数据源不可用:', errorMessage)

    return {
      success: false,
      error: errorMessage,
    }
  }
}

/**
 * 获取已加载的插件实例
 * 如果尚未加载则先尝试加载
 */
export function getAddon(): NativeAddon | null {
  if (!cachedAddon) {
    loadAddon()
  }
  return cachedAddon
}

/**
 * 检查插件是否已成功加载
 */
export function isAddonLoaded(): boolean {
  return !!cachedAddon
}

/**
 * 重新加载插件（用于热重载或错误恢复）
 */
export function reloadAddon(): AddonLoadResult {
  cachedAddon = null
  loadAttempted = false
  return loadAddon()
}
