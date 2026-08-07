import { createServer, type Server, type Socket } from 'node:net'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { closeSync, mkdirSync, openSync, readdirSync, rmSync, writeSync } from 'node:fs'
import { unlink } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import { availableParallelism, hostname } from 'node:os'
import { IndependentTaskPool } from './independent_task_pool'
import { BROKER_PIPE_PATH, BROKER_PROTOCOL_VERSION, type BrokerRequest, type BrokerResponse } from './broker_protocol'
import { getAddon, isAddonLoaded } from './native_loader'
import { applyPolicyToKernel, getPersistedPolicy, initializePolicyStore, normalizePolicy, persistPolicy, preparePolicyUpdate } from './policy_store'
import { getTrustedUnlockInfo, trustedUnlock } from './trusted_unlock'
import { adjudicateFile, invalidateFileVerdicts } from './file_content_adjudicator'
import { processOutboundReady, pruneDeliveredTransactions, recoverOutboundTransactions } from './outbound_delivery'
import { isPackagedRuntime, quitRuntime, runtimeResourcesPath } from './runtime'
import { resolveFileIdentity, resolveProcessIdentity, resolveProcessIdentityForProcessKey } from './process_identity'
import { EdrRuntime } from './edr_runtime'
import { EdrIngestion } from './edr_ingestion'
import { EdrLocalSensors, type EdrLocalSensorSnapshot } from './edr_local_sensors'
import { EdrSignedBaselineStore } from './edr_signed_baseline'
import { EdrResponseStore } from './edr_response_store'
import { EdrResponseCoordinator } from './edr_response_coordinator'
import { EdrResponseAdapter } from './edr_response_adapter'
import { EdrRecoveryExecutor } from './edr_recovery'
import type { EdrFinding, EdrObservation, EdrQueueStats, EdrResponseRecord, EdrTransportEvent } from './edr_types'
import {
  assertAgentSummaryParams,
  createAgentSummary,
  mapFindingToUserEvent,
  parseAgentEventsLimit,
} from './agent_view'
import {
  getPolicySourceStatus,
  refreshPolicySource,
  restoreCachedPolicyFromSource,
  startPolicySource,
  stopPolicySource,
} from './policy_source'

let brokerServer: Server | null = null
let startedAt = 0
let eventPumpActive = false
let eventPumpPromise: Promise<void> | null = null
let deliveryQueue: Promise<void> = Promise.resolve()
const MAX_REALTIME_SCANS = Math.max(4, Math.min(8, availableParallelism()))
const realtimeScanPool = new IndependentTaskPool(MAX_REALTIME_SCANS,
  (fileName, waitMs, active, concurrency) => addonDebugLog('fileaudit',
    `scan dequeued waitMs=${waitMs} active=${active}/${concurrency} path=${fileName}`))
let localSystemIdentity: boolean | null = null
let recoveryStarted = false
let edrRuntime: EdrRuntime | null = null
let edrIngestion: EdrIngestion | null = null
let edrLocalSensors: EdrLocalSensors | null = null
let edrSignedBaseline: EdrSignedBaselineStore | null = null
let edrResponseAdapter: EdrResponseAdapter | null = null
let edrResponseStore: EdrResponseStore | null = null
let edrRecoveryExecutor: EdrRecoveryExecutor | null = null
let edrResponseQueue: Promise<void> = Promise.resolve()
let edrResponseGeneration = Date.now()
const brokerFileEvents: any[] = []
const brokerNetEvents: any[] = []
const brokerEdrResponseEvents: any[] = []
const MAX_BROKER_EVENTS = 512
const FILE_EVENT_SIZE = 3648
const NET_EVENT_SIZE = 5624
const eventTypes = [
  'unknown', 'file_create', 'file_write', 'file_read', 'file_delete', 'file_rename',
  'network_connect', 'network_disconnect', 'http_request', 'http_response',
  'ftp_command', 'registry_change', 'sni_capture', 'file_outbound_ready',
  'file_inbound_ready',
]
const actions = ['allowed', 'blocked', 'logged', 'quarantined']
const directions = ['unknown', 'local', 'inbound', 'outbound']
const channels = ['unknown', 'local', 'vmware', 'network_share', 'removable', 'im', 'cloud_drive']

function enumValue(values: string[], value: number, fallback = 'unknown'): string {
  return values[value] || fallback
}

function utf16Field(buffer: Buffer, offset: number, capacity: number, length: number): string {
  const characters = Math.min(length, capacity)
  return buffer.subarray(offset, offset + characters * 2).toString('utf16le').split('\0', 1)[0]
}

function asciiField(buffer: Buffer, offset: number, capacity: number, length: number): string {
  return buffer.subarray(offset, offset + Math.min(length, capacity)).toString('utf8').split('\0', 1)[0]
}

function normalizeRawPath(value: string): string {
  const lower = value.toLowerCase()
  if (lower.startsWith('\\??\\unc\\') || lower.startsWith('\\\\?\\unc\\')) {
    return `\\\\${value.slice(8)}`
  }
  if (lower.startsWith('\\??\\') || lower.startsWith('\\\\?\\')) return value.slice(4)
  if (lower.startsWith('\\systemroot\\')) {
    return join(process.env.SystemRoot || 'C:\\Windows', value.slice(12))
  }
  return value
}

function scanPathForRawPath(value: string): string {
  if (value.toLowerCase().startsWith('\\device\\')) {
    return `\\\\?\\GLOBALROOT${value}`
  }
  return normalizeRawPath(value)
}

function parseRawFileEvent(value: unknown): any | null {
  if (!Buffer.isBuffer(value) || value.length !== FILE_EVENT_SIZE) return null
  const rawFileName = utf16Field(value, 544, 512, value.readUInt16LE(542))
  const rawOriginalFileName = utf16Field(value, 1570, 512, value.readUInt16LE(1568))
  const rawQuarantineFileName = utf16Field(value, 2596, 512, value.readUInt16LE(2594))
  const timestamp = value.readBigInt64LE(8)
  return {
    hasEvent: true,
    type: enumValue(eventTypes, value.readUInt32LE(0)),
    processId: value.readUInt32LE(16),
    processName: utf16Field(value, 22, 260, value.readUInt16LE(20)),
    fileName: normalizeRawPath(rawFileName),
    originalFileName: normalizeRawPath(rawOriginalFileName),
    quarantineFileName: normalizeRawPath(rawQuarantineFileName),
    rawFileName,
    rawOriginalFileName,
    rawQuarantineFileName,
    fileSize: value.readUInt32LE(3620),
    fileSizeHigh: value.readUInt32LE(3624),
    lastWriteTimeLow: value.readUInt32LE(3628),
    lastWriteTimeHigh: value.readUInt32LE(3632),
    action: enumValue(actions, value.readUInt32LE(3636), 'logged'),
    direction: enumValue(directions, value.readUInt32LE(3640)),
    channel: enumValue(channels, value.readUInt32LE(3644)),
    timestamp: Number(timestamp),
    timestampMs: timestamp > 116444736000000000n
      ? Number((timestamp - 116444736000000000n) / 10000n)
      : 0,
  }
}

function parseRawNetEvent(value: unknown): any | null {
  if (!Buffer.isBuffer(value) || value.length !== NET_EVENT_SIZE) return null
  const timestamp = value.readBigInt64LE(8)
  const bodyLength = Math.min(value.readUInt16LE(3554), 2048)
  return {
    hasEvent: true,
    type: enumValue(eventTypes, value.readUInt32LE(0)),
    processId: value.readUInt32LE(16),
    processName: utf16Field(value, 22, 256, value.readUInt16LE(20)),
    remoteAddress: asciiField(value, 536, 128, value.readUInt16LE(534)),
    localAddress: asciiField(value, 666, 128, value.readUInt16LE(664)),
    url: utf16Field(value, 796, 1024, value.readUInt16LE(794)),
    sniDomain: utf16Field(value, 2846, 256, value.readUInt16LE(2844)),
    contentType: utf16Field(value, 3360, 64, value.readUInt16LE(3358)),
    contentEncoding: utf16Field(value, 3490, 32, value.readUInt16LE(3488)),
    bodyPreview: Buffer.from(value.subarray(3556, 3556 + bodyLength)),
    protocol: value.readUInt8(5604),
    remotePort: value.readUInt16LE(5606),
    localPort: value.readUInt16LE(5608),
    action: enumValue(actions, value.readUInt32LE(5612), 'logged'),
    timestamp: Number(timestamp),
    timestampMs: timestamp > 116444736000000000n
      ? Number((timestamp - 116444736000000000n) / 10000n)
      : 0,
  }
}

function isRunningAsLocalSystem(): boolean {
  if (localSystemIdentity !== null) return localSystemIdentity
  const whoami = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe')
  const result = spawnSync(whoami, ['/user', '/fo', 'csv', '/nh'], {
    windowsHide: true,
    encoding: 'utf8',
  })
  localSystemIdentity = result.status === 0 && /"S-1-5-18"/i.test(result.stdout || '')
  return localSystemIdentity
}

function enqueueRealtimeScan(fileName: string, task: () => Promise<void>): void {
  void realtimeScanPool.enqueue(fileName, task).catch((error: any) => {
    console.warn(`[fileaudit] file adjudication failed path=${fileName}:`, error)
    addonDebugLog('fileaudit', `scan failed path=${fileName} error=${error?.message || String(error)}`)
  })
}

export function isSystemBrokerMode(): boolean {
  return process.env.PS_SYSTEM_BROKER === '1' ||
    process.argv.some((argument) => argument === '--ps-broker' || argument.startsWith('--ps-broker='))
}

function driverPath(): string | undefined {
  return isPackagedRuntime() ? join(runtimeResourcesPath(), 'driver', 'PersonalSafer.sys') : undefined
}

function requireKernel(): { addon: any; kernel: any } {
  const addon = getAddon()
  if (!addon || !isAddonLoaded()) throw new Error('NATIVE_ADDON_UNAVAILABLE')
  const kernel = addon.dlp?.kernel_comm
  if (!kernel?.connect?.()) throw new Error('DRIVER_DEVICE_UNAVAILABLE')
  const connection = kernel.getConnectionState?.()
  if (connection?.canControl !== true) throw new Error('BROKER_CONTROL_HANDLE_UNAVAILABLE')
  return { addon, kernel }
}

function initializeManagedStorage(quarantineRoot: string): void {
  const dataRoot = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer')
  const eventsRoot = join(dataRoot, 'edr', 'events')
  const managedDirectories = [
    join(dataRoot, 'config'),
    join(dataRoot, 'edr'),
    eventsRoot,
    join(quarantineRoot, 'OutboundStaging'),
    join(quarantineRoot, 'Blocked'),
    join(dataRoot, 'OutboundTransactions'),
  ]
  for (const directory of managedDirectories) mkdirSync(directory, { recursive: true })
  if (!isRunningAsLocalSystem()) throw new Error('MANAGED_STORAGE_REQUIRES_LOCAL_SYSTEM')

  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  const applyAcls = () => {
    for (const directory of managedDirectories) {
      const result = spawnSync(icacls, [
        directory,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:(OI)(CI)F',
        '*S-1-5-32-544:(OI)(CI)F',
        '/T', '/C', '/Q',
      ], { windowsHide: true, encoding: 'utf8' })
      if (result.status !== 0) {
        throw new Error(`MANAGED_STORAGE_ACL_FAILED:${directory}:${result.stderr || result.stdout}`)
      }
    }
  }

  applyAcls()
  try {
    probeManagedStorage(dataRoot)
    return
  } catch (error: any) {
    if (!['EPERM', 'EACCES'].includes(error?.code || '')) {
      throw new Error(`MANAGED_STORAGE_WRITE_PROBE_FAILED:${error?.code || error?.message || String(error)}`)
    }
  }

  const reset = spawnSync(icacls, [eventsRoot, '/reset', '/T', '/C', '/Q'], {
    windowsHide: true,
    encoding: 'utf8',
  })
  if (reset.status !== 0) {
    throw new Error(`MANAGED_STORAGE_ACL_RESET_FAILED:${eventsRoot}:${reset.stderr || reset.stdout}`)
  }
  applyAcls()
  try {
    probeManagedStorage(dataRoot)
  } catch (error: any) {
    throw new Error(`MANAGED_STORAGE_WRITE_PROBE_FAILED:${error?.code || error?.message || String(error)}`)
  }
}

function probeManagedStorage(dataRoot: string): void {
  const eventsRoot = join(dataRoot, 'edr', 'events')
  mkdirSync(eventsRoot, { recursive: true })
  const probePath = join(eventsRoot, `.write-probe-${process.pid}-${Date.now()}`)
  let descriptor: number | null = null
  try {
    descriptor = openSync(probePath, 'wx')
    writeSync(descriptor, 'probe', undefined, 'utf8')
    closeSync(descriptor)
    descriptor = null
    for (const name of readdirSync(eventsRoot)) {
      if (!/^events-.*\.jsonl$/.test(name)) continue
      const existing = openSync(join(eventsRoot, name), 'a')
      closeSync(existing)
    }
  } finally {
    if (descriptor !== null) closeSync(descriptor)
    rmSync(probePath, { force: true })
  }
}

function brokerQuarantineRoot(): string {
  return join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'Quarantine')
}

function loadAndRestore(storageInitialized = false): any {
  const addon = getAddon()
  if (!addon || !isAddonLoaded()) throw new Error('NATIVE_ADDON_UNAVAILABLE')
  const quarantineRoot = brokerQuarantineRoot()
  if (!storageInitialized) initializeManagedStorage(quarantineRoot)
  const loadResult = addon.dlp.driver_loader.load(driverPath())
  if (!loadResult?.success) throw new Error(loadResult?.error || 'DRIVER_LOAD_FAILED')
  const { kernel } = requireKernel()
  if (!kernel.initializeProtection?.()) throw new Error('PROTECTION_INITIALIZATION_FAILED')
  if (!kernel.setQuarantineConfig?.({
    enabled: true,
    rootDirectory: `\\??\\${quarantineRoot}`,
  })) throw new Error('QUARANTINE_INITIALIZATION_FAILED')
  const policyResult = applyPolicyToKernel(addon, getPersistedPolicy(), edrRuntime?.getPolicy())
  if (!policyResult.success) throw new Error(policyResult.error || 'POLICY_RESTORE_FAILED')
  startBrokerEventPump(kernel)
  scheduleRecovery(addon)
  return { ...loadResult, policy: getPersistedPolicy() }
}

function appendBounded(target: any[], values: any[]): void {
  target.push(...values)
  if (target.length > MAX_BROKER_EVENTS) target.splice(0, target.length - MAX_BROKER_EVENTS)
}

function logEdrFindings(findings: any[]): void {
  for (const finding of findings) {
    console.warn(`[edr] finding rule=${finding.ruleId} severity=${finding.severity} process=${finding.processName} target=${finding.target}`)
    addonDebugLog('edr', `finding rule=${finding.ruleId} severity=${finding.severity} process=${finding.processName} target=${finding.target}`)
  }
  if (findings.length && edrResponseAdapter) {
    edrResponseQueue = edrResponseQueue.then(async () => {
      await edrResponseAdapter?.handleFindings(findings as EdrFinding[])
    }).catch((error: any) => {
      addonDebugLog('edr', `response scheduling failed error=${error?.message || String(error)}`)
    })
  }
}

function recordBrokerFileEvents(values: any[]): void {
  appendBounded(brokerFileEvents, values)
  if (!edrRuntime) return
  for (const value of values) logEdrFindings(edrRuntime.ingestFileEvent(value))
}

function recordBrokerNetEvents(values: any[]): void {
  appendBounded(brokerNetEvents, values)
  if (!edrRuntime) return
  for (const value of values) logEdrFindings(edrRuntime.ingestNetEvent(value))
}

function publishEdrTransportHealth(stats: EdrQueueStats | null | undefined): void {
  if (!edrRuntime || !edrIngestion) return
  const health = edrIngestion.health(stats)
  edrRuntime.setCapability(
    'event_transport',
    health.state,
    `${health.details}; metrics=${JSON.stringify(health.metrics)}`,
  )
}

function drainEdrTransport(): void {
  if (!edrRuntime || !edrIngestion) return
  const reader = getAddon()?.edr?.event_reader
  if (!reader?.readEventBatch || !reader?.getQueueStats) {
    publishEdrTransportHealth(null)
    return
  }

  try {
    const stats = reader.getQueueStats() as EdrQueueStats
    for (let batchIndex = 0; batchIndex < 8; ++batchIndex) {
      const batch = reader.readEventBatch()
      if (!batch?.available) {
        edrRuntime.setCapability(
          'event_transport',
          'degraded',
          `EDR V2 event read unavailable (${Number(batch?.errorCode) || 0})`,
        )
        return
      }
      const events = Array.isArray(batch.events) ? batch.events as EdrTransportEvent[] : []
      if (events.length === 0) break
      for (const event of events) {
        const accepted = edrIngestion.accept(event)
        if (accepted.accepted) logEdrFindings(edrRuntime.ingestTransportEvent(event))
      }
    }
    publishEdrTransportHealth(stats)
  } catch (error: any) {
    const message = error?.message || String(error)
    if (message.includes('EDR_EVENT_BATCH_INVALID') || message.includes('EDR_EVENT_RECORD_INVALID')) {
      edrIngestion.markMalformed()
    }
    edrRuntime.setCapability(
      'event_transport',
      'degraded',
      `EDR V2 event drain failed: ${message}`,
    )
  }
}

function scheduleRecovery(addon: any): void {
  if (recoveryStarted) return
  recoveryStarted = true
  deliveryQueue = deliveryQueue.then(async () => {
    const recovered = await recoverOutboundTransactions(addon)
    recordBrokerFileEvents(recovered.map((item) => item.auditEvent))
    await pruneDeliveredTransactions()
  }).catch((error) => console.warn('[broker] outbound recovery failed:', error))
}

async function removeBlockedInboundFile(path: string): Promise<void> {
  let lastError: unknown
  for (const delayMs of [0, 150, 500, 1_000]) {
    if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs))
    try {
      await unlink(path)
      console.warn(`[fileaudit] blocked inbound file removed path=${path}`)
      addonDebugLog('fileaudit', `blocked inbound file removed path=${path}`)
      return
    } catch (error: any) {
      if (error?.code === 'ENOENT') return
      lastError = error
    }
  }
  const message = lastError instanceof Error ? lastError.message : String(lastError)
  console.error(`[fileaudit] blocked inbound file removal failed path=${path} error=${message}`)
  addonDebugLog('fileaudit', `blocked inbound file removal failed path=${path} error=${message}`)
}

function addonDebugLog(moduleName: string, message: string): void {
  try {
    getAddon()?.debugLog?.(moduleName, message)
  } catch {}
}

function scheduleAdjudication(addon: any, kernel: any, event: any): void {
  if (event?.type === 'file_outbound_ready') {
    deliveryQueue = deliveryQueue.then(async () => {
      const result = await processOutboundReady(addon, event)
      recordBrokerFileEvents([result.auditEvent])
    }).catch((error) => console.warn('[broker] outbound delivery failed:', error))
    return
  }
  const inboundReady = event?.type === 'file_inbound_ready'
  const inspectableReadChannels = new Set(['vmware', 'im', 'cloud_drive'])
  if (!event?.fileName ||
      (inboundReady ? event.channel !== 'vmware' :
        event.type !== 'file_read' || !inspectableReadChannels.has(event.channel))) return
  const scanPath = scanPathForRawPath(event.rawFileName || event.fileName)
  const scanTimestampMs = Number(event.timestampMs) > 0
    ? Number(event.timestampMs)
    : (Date.parse(String(event.timestamp || '')) || Date.now())
  const scanProcessId = Number(event.processId || event.pid) || 0
  const scanProcessKey = edrRuntime?.resolveProcessKey(scanProcessId, scanTimestampMs) || undefined
  enqueueRealtimeScan(scanPath, async () => {
    const processIdentity = resolveProcessIdentityForProcessKey(
      Number(event.processId || event.pid) || 0,
      event.processName || '',
      scanProcessKey,
    )
    console.log(`[fileaudit] scan request direction=${event.direction} channel=${event.channel} path=${scanPath}`)
    addonDebugLog('fileaudit', `scan request direction=${event.direction} channel=${event.channel} path=${scanPath}`)
    let verdict = await adjudicateFile(scanPath, event.channel || 'local', {
      processId: Number(event.processId || event.pid) || 0,
      processName: event.processName || '',
      direction: event.direction || 'unknown',
      identity: processIdentity,
    })
    if (!inboundReady && verdict?.evidence?.sourceIdentity) {
      const identity = verdict.evidence.sourceIdentity
      const size = (BigInt(Number(event.fileSizeHigh) >>> 0) << 32n) |
        BigInt(Number(event.fileSize) >>> 0)
      const lastWrite = (BigInt(Number(event.lastWriteTimeHigh) >>> 0) << 32n) |
        BigInt(Number(event.lastWriteTimeLow) >>> 0)
      if (BigInt(identity.size) !== size || BigInt(identity.lastWriteFileTime) !== lastWrite) {
        const failureAction = getPersistedPolicy().fileContentInspection
          ?.failureModeByChannel?.[event.channel === 'cloud_drive' ? 'cloudDrive' : event.channel] || 'block'
        verdict = {
          fileName: event.fileName,
          policyGeneration: getPersistedPolicy().policyGeneration,
          action: failureAction,
          ttlSeconds: 1,
          reason: 'SOURCE_IDENTITY_CHANGED',
        }
      }
    }
    if (verdict?.evidence) {
      recordBrokerFileEvents([{
        type: 'content_scan',
        action: verdict.action,
        fileName: verdict.fileName,
        processId: event.processId || event.pid || 0,
        processName: event.processName || '',
        processKey: scanProcessKey,
        channel: event.channel || 'local',
        direction: event.direction || (inboundReady ? 'inbound' : 'outbound'),
        timestamp: new Date().toISOString(),
        timestampMs: scanTimestampMs,
        details: {
          sha256: verdict.evidence.sha256,
          detectedType: verdict.evidence.detectedType,
          matches: verdict.evidence.matches,
          classification: verdict.evidence.classification,
          warnings: verdict.evidence.warnings,
          metrics: verdict.evidence.metrics,
          identity: verdict.processIdentity,
          reason: verdict.reason,
        },
      }])
    } else if (inboundReady && verdict) {
      recordBrokerFileEvents([{
        type: 'content_scan',
        action: verdict.action,
        fileName: event.fileName,
        processId: event.processId || event.pid || 0,
        processName: event.processName || '',
        processKey: scanProcessKey,
        channel: event.channel || 'vmware',
        direction: event.direction || 'inbound',
        timestamp: new Date().toISOString(),
        timestampMs: scanTimestampMs,
        details: { reason: verdict.reason },
      }])
    }
    const submission = verdict ? {
      ...verdict,
      fileName: event.rawFileName || event.fileName,
      fileSize: Number(event.fileSize) >>> 0,
      fileSizeHigh: Number(event.fileSizeHigh) >>> 0,
      lastWriteTimeLow: Number(event.lastWriteTimeLow) >>> 0,
      lastWriteTimeHigh: Number(event.lastWriteTimeHigh) >>> 0,
    } : null
    if (verdict) {
      console.log(`[fileaudit] scan verdict action=${verdict.action} reason=${verdict.reason} path=${scanPath}`)
      addonDebugLog('fileaudit', `scan verdict action=${verdict.action} reason=${verdict.reason} path=${scanPath}`)
      if (verdict.evidence?.detectedType?.family === 'image') {
        addonDebugLog('fileaudit',
          `ocr completed chars=${verdict.evidence.metrics?.extractedTextChars || 0} languages=${(verdict.evidence.metrics?.ocrLanguages || []).join('+')} confidence=${verdict.evidence.metrics?.ocrConfidence ?? 'unknown'} keywordMatches=${verdict.evidence.metrics?.ocrKeywordMatches || 0}/${verdict.evidence.metrics?.ocrKeywordRules || 0} warnings=${(verdict.evidence.warnings || []).join(',')} path=${scanPath}`)
      }
    }
    if (inboundReady && verdict && (verdict.action === 'block' || verdict.action === 'quarantine')) {
      await removeBlockedInboundFile(scanPath)
    } else if (submission && !kernel.submitFileVerdict?.(submission)) {
      console.warn('[fileaudit] kernel rejected file verdict:', submission.fileName)
    }
  })
}

function startBrokerEventPump(kernel: any): void {
  if (eventPumpActive) return
  eventPumpActive = true
  edrRuntime?.setCapability('file_sensor', 'active', 'MiniFilter raw event adapter connected')
  edrRuntime?.setCapability('network_sensor', 'active', 'WFP raw event adapter connected')
  console.log('[broker] raw event pump started')
  eventPumpPromise = (async () => {
    let firstDrain = true
    while (eventPumpActive) {
      try {
        kernel.sendContentHeartbeat?.(getPersistedPolicy().policyGeneration)
      } catch {}
      // The packaged SYSTEM broker must not use the native AsyncWorker wait.
      // Electron can terminate with STATUS_BREAKPOINT when that worker resolves
      // after driver startup. Bounded polling keeps the event loop responsive.
      await new Promise((resolve) => setTimeout(resolve, 250))
      if (!eventPumpActive) break
      try {
        drainEdrTransport()
        if (firstDrain) console.log('[broker] first raw file-event drain started')
        for (let i = 0; i < 64; ++i) {
          const rawEvent = kernel.readFileEventRaw?.()
          if (!rawEvent) break
          const event = parseRawFileEvent(rawEvent)
          if (!event) throw new Error('INVALID_RAW_FILE_EVENT_ABI')
          recordBrokerFileEvents([event])
          const addon = getAddon()
          scheduleAdjudication(addon, kernel, event)
        }
        if (firstDrain) console.log('[broker] first raw file-event drain completed')
        for (let i = 0; i < 32; ++i) {
          const rawEvent = kernel.readNetEventRaw?.()
          if (!rawEvent) break
          const event = parseRawNetEvent(rawEvent)
          if (!event) throw new Error('INVALID_RAW_NET_EVENT_ABI')
          recordBrokerNetEvents([event])
        }
        if (firstDrain) console.log('[broker] first raw network-event drain completed')
        firstDrain = false
      } catch (error) {
        console.warn('[broker] event drain failed:', error)
        const details = error instanceof Error ? error.message : String(error)
        edrRuntime?.setCapability('file_sensor', 'degraded', details)
        edrRuntime?.setCapability('network_sensor', 'degraded', details)
      }
    }
  })()
}

async function dispatch(request: BrokerRequest): Promise<any> {
  if (request.version !== BROKER_PROTOCOL_VERSION) throw new Error('BROKER_PROTOCOL_MISMATCH')
  switch (request.method) {
    case 'health': {
      const addon = getAddon()
      const connection = addon?.dlp?.kernel_comm?.getConnectionState?.() || null
      return {
        pid: process.pid,
        uptimeMs: Date.now() - startedAt,
        runningAsSystem: isRunningAsLocalSystem(),
        addonLoaded: isAddonLoaded(),
        connection,
        trustedUnlock: getTrustedUnlockInfo(),
        policySource: getPolicySourceStatus(),
        edr: edrRuntime?.getStatus() || null,
      }
    }
    case 'agent.summary': {
      assertAgentSummaryParams(request.params)
      const addon = getAddon()
      const connection = addon?.dlp?.kernel_comm?.getConnectionState?.() || null
      const protectionState = connection?.connected === true
        ? addon?.dlp?.kernel_comm?.getProtectionState?.() || null
        : null
      const sourceStatus = getPolicySourceStatus()
      const edrStatus = edrRuntime?.getStatus() || null
      const managementConnected = sourceStatus.enabled === true && sourceStatus.running === true &&
        sourceStatus.lastSuccessAt !== null && sourceStatus.lastError === null
      return createAgentSummary({
        serviceRunning: true,
        driverHealthy: isAddonLoaded() && connection?.connected === true && connection?.canControl === true,
        protectionReadable: protectionState !== null && typeof protectionState?.enabled === 'boolean' &&
          typeof protectionState?.locked === 'boolean',
        protectionEnabled: protectionState?.enabled === true,
        maintenanceActive: protectionState?.enabled === true && protectionState?.locked === false,
        managementError: sourceStatus.lastError !== null,
        edrRuntimeAvailable: edrStatus !== null,
        capabilityStates: edrStatus?.capabilities.map((capability) => capability.state) || [],
        ruleHealthStates: edrStatus?.ruleHealth.map((rule) => rule.state) || [],
        highRiskFindingCount: (edrStatus?.findingsBySeverity.critical || 0) +
          (edrStatus?.findingsBySeverity.high || 0),
        managementConfigured: sourceStatus.enabled,
        managementConnected,
        lastSyncAt: sourceStatus.lastSuccessAt,
        deviceName: hostname(),
        version: process.env.npm_package_version || '1.0.0.1',
        eventCount: edrStatus?.findingCount || 0,
      })
    }
    case 'agent.events':
      return requireEdrRuntime().getFindings(parseAgentEventsLimit(request.params)).map(mapFindingToUserEvent)
    case 'driver.load':
      return loadAndRestore()
    case 'driver.unload': {
      const { addon, kernel } = requireKernel()
      trustedUnlock(kernel, {
        ttlSeconds: Number(request.params?.ttlSeconds) || 120,
        operation: 'driver_unload',
        target: 'PersonalSafer',
        policyGeneration: getPersistedPolicy().policyGeneration,
      })
      try {
        kernel.disconnect?.()
        const result = addon.dlp.driver_loader.unload()
        if (!result?.success) throw new Error(result?.error || 'DRIVER_UNLOAD_FAILED')
        return result
      } finally {
        kernel.connect?.()
        kernel.relockProtection?.()
      }
    }
    case 'driver.status': {
      const { addon, kernel } = requireKernel()
      return {
        loadState: addon.dlp.driver_loader.getLoadState?.(),
        connection: kernel.getConnectionState?.(),
        status: kernel.getDriverStatus?.(),
      }
    }
    case 'policy.get': {
      const { addon } = requireKernel()
      return {
        ...getPersistedPolicy(),
        ...(addon.dlp.policy_manager.getPolicy?.() || {}),
        fileContentInspection: getPersistedPolicy().fileContentInspection,
        applicationControl: getPersistedPolicy().applicationControl,
        endpointControls: getPersistedPolicy().endpointControls,
        unifiedRules: getPersistedPolicy().unifiedRules,
        httpsInspection: getPersistedPolicy().httpsInspection,
      }
    }
    case 'policy.set': {
      const { addon } = requireKernel()
      const candidate = preparePolicyUpdate(request.params?.policy)
      const result = applyPolicyToKernel(addon, candidate, edrRuntime?.getPolicy())
      if (!result.success) throw new Error(result.error || 'POLICY_UPDATE_FAILED')
      const persisted = persistPolicy({
        ...candidate,
        ...(result.policy || {}),
        fileContentInspection: candidate.fileContentInspection,
        applicationControl: candidate.applicationControl,
        endpointControls: candidate.endpointControls,
        unifiedRules: candidate.unifiedRules,
        httpsInspection: candidate.httpsInspection,
      })
      invalidateFileVerdicts()
      requireKernel().kernel.sendContentHeartbeat?.(persisted.policyGeneration)
      return { ...result, policy: persisted }
    }
    case 'policy.sourceStatus':
      return getPolicySourceStatus()
    case 'policy.refresh':
      return refreshPolicySource()
    case 'quarantine.get':
      return requireKernel().kernel.getQuarantineConfig?.()
    case 'quarantine.set': {
      const ok = requireKernel().kernel.setQuarantineConfig?.(request.params?.config)
      if (!ok) throw new Error('QUARANTINE_UPDATE_FAILED')
      return { success: true }
    }
    case 'protection.status':
      return requireKernel().kernel.getProtectionState?.()
    case 'protection.unlock': {
      const { kernel } = requireKernel()
      const requestedOperation = request.params?.operation
      const operation = requestedOperation === 'product_repair' ? 'product_repair' : 'product_uninstall'
      trustedUnlock(kernel, {
        ttlSeconds: Number(request.params?.ttlSeconds) || 120,
        operation,
        target: 'PersonalSafer',
        policyGeneration: getPersistedPolicy().policyGeneration,
      })
      return kernel.getProtectionState?.()
    }
    case 'protection.relock': {
      const { kernel } = requireKernel()
      if (!kernel.relockProtection?.()) throw new Error('PROTECTION_RELOCK_FAILED')
      return kernel.getProtectionState?.()
    }
    case 'events.read': {
      const fileEvents = brokerFileEvents.splice(0, brokerFileEvents.length)
      const netEvents = brokerNetEvents.splice(0, brokerNetEvents.length)
      const edrResponseEvents = brokerEdrResponseEvents.splice(0, brokerEdrResponseEvents.length)
      return { fileEvents, netEvents, edrResponseEvents }
    }
    case 'file.submitVerdict': {
      const ok = requireKernel().kernel.submitFileVerdict?.(request.params?.verdict)
      if (!ok) throw new Error('FILE_VERDICT_REJECTED')
      return { success: true }
    }
    case 'edr.status':
      return requireEdrRuntime().getStatus()
    case 'edr.findings':
      return requireEdrRuntime().getFindings(Math.max(1, Math.min(1000, Number(request.params?.limit) || 200)))
    case 'edr.policy.get':
      return requireEdrRuntime().getPolicy()
    case 'service.shutdown':
      setTimeout(() => quitRuntime(), 50)
      return { stopping: true }
    default:
      throw new Error('BROKER_METHOD_NOT_ALLOWED')
  }
}

function requireEdrRuntime(): EdrRuntime {
  if (!edrRuntime) throw new Error('EDR_RUNTIME_UNAVAILABLE')
  return edrRuntime
}

function parseFrozenProcessTargets(record: EdrResponseRecord): Array<{ pid: number; createTimeMs: number }> {
  const raw = String(record.target.processTargetsJson || '')
  if (!raw || createHash('sha256').update(raw, 'utf8').digest('hex') !== record.target.processTargetsSha256) {
    throw new Error('EDR_RESPONSE_TARGET_DIGEST_MISMATCH')
  }
  const values = JSON.parse(raw)
  if (!Array.isArray(values) || values.length < 1 || values.length > 256 ||
      values.length !== Number(record.target.processTargetCount)) throw new Error('EDR_RESPONSE_TARGET_COUNT_INVALID')
  return values.map((value) => {
    const pid = Number(value?.pid)
    const createTimeMs = Number(value?.createTimeMs)
    if (!Number.isInteger(pid) || pid <= 0 || !Number.isSafeInteger(createTimeMs) || createTimeMs <= 0) {
      throw new Error('EDR_RESPONSE_TARGET_INVALID')
    }
    return { pid, createTimeMs }
  })
}

async function executeEdrResponse(record: EdrResponseRecord, signal: AbortSignal): Promise<Record<string, unknown>> {
  if (signal.aborted) throw new Error('EDR_RESPONSE_ABORTED')
  const addon = getAddon()
  if (!addon?.edr) throw new Error('EDR_NATIVE_RESPONSE_UNAVAILABLE')
  if (record.action === 'suspend_process_tree' || record.action === 'terminate_process_tree') {
    const targets = parseFrozenProcessTargets(record)
    const executor = addon.edr.response_executor?.executeProcessAction
    if (!executor) throw new Error('EDR_PROCESS_RESPONSE_UNAVAILABLE')
    const action = record.action === 'suspend_process_tree' ? 'suspend' : 'terminate'
    const result = await executor({ action, targets, deadlineMs: 30_000 })
    if (!result?.success) throw new Error('EDR_PROCESS_RESPONSE_FAILED')
    if (action === 'suspend') {
      const channel = addon.edr.response_channel
      const generation = ++edrResponseGeneration
      if (!channel?.setProcessContainment?.({
        generation,
        policyGeneration: record.policyGeneration,
        expiresAtMs: Date.now() + 30 * 60_000,
        targets,
      })) throw new Error('EDR_PROCESS_CONTAINMENT_FAILED')
      return { success: true, action, targetCount: targets.length, containmentGeneration: generation }
    }
    return { success: true, action, targetCount: targets.length }
  }
  if (record.action === 'quarantine_file') {
    if (!edrRecoveryExecutor) throw new Error('EDR_QUARANTINE_UNAVAILABLE')
    const sourcePath = String(record.target.sourcePath || '')
    const expectedIdentity = edrRecoveryExecutor.inspectFile(sourcePath)
    return edrRecoveryExecutor.quarantineFile({
      responseId: record.responseId,
      incidentId: record.incidentId,
      findingId: record.findingId,
      sourcePath,
      actorProcessKey: String(record.target.processKey || ''),
      policyGeneration: record.policyGeneration,
      expectedIdentity,
    })
  }
  if (record.action === 'isolate_network' || record.action === 'release_network') {
    const policy = requireEdrRuntime().getPolicy()
    const endpoints = policy.managementEndpoints.flatMap((endpoint) => {
      const protocols = endpoint.protocol === 'any' ? [6, 17] as const : [endpoint.protocol === 'tcp' ? 6 : 17] as const
      return protocols.map((protocol) => ({
        addressFamily: endpoint.family === 'ipv4' ? 4 as const : 6 as const,
        protocol,
        port: endpoint.port,
        address: endpoint.address,
      }))
    })
    const generation = ++edrResponseGeneration
    const enabled = record.action === 'isolate_network'
    if (!addon.edr.response_channel?.setNetworkIsolation?.({
      generation,
      enabled,
      policyGeneration: record.policyGeneration,
      endpoints,
    })) throw new Error('EDR_NETWORK_ISOLATION_FAILED')
    return { success: true, enabled, generation, managementEndpointCount: policy.managementEndpoints.length }
  }
  if (record.action === 'rollback_persistence') {
    if (!edrRecoveryExecutor) throw new Error('EDR_PERSISTENCE_ROLLBACK_UNAVAILABLE')
    return edrRecoveryExecutor.rollbackPersistence({
      responseId: record.responseId,
      incidentId: record.incidentId,
      findingId: record.findingId,
      actorProcessKey: String(record.target.processKey || ''),
      policyGeneration: record.policyGeneration,
      targetKind: 'registry',
      normalizedTarget: String(record.target.sourcePath || record.target.targetDomain || ''),
      originalType: String(record.target.evidence_originalType || 'registry'),
      originalValueDigest: String(record.target.evidence_beforeDigest || ''),
      aclDigest: String(record.target.evidence_aclDigest || ''),
      trustedBlob: record.target.evidence_trustedBlob === true,
      encryptedBlobRef: String(record.target.evidence_encryptedBlobRef || ''),
    })
  }
  throw new Error('EDR_RESPONSE_ACTION_UNSUPPORTED')
}

function startEdrResponses(storageRoot: string): void {
  const runtime = requireEdrRuntime()
  edrResponseStore = new EdrResponseStore(join(storageRoot, 'responses'))
  const quarantineRoot = isPackagedRuntime() ? join(brokerQuarantineRoot(), 'Edr') : join(storageRoot, 'quarantine')
  edrRecoveryExecutor = new EdrRecoveryExecutor({
    store: edrResponseStore,
    quarantineRoot,
    rollbackPersistence: async (input) => {
      const executor = getAddon()?.edr?.response_executor?.rollbackPersistence
      if (!executor || !edrSignedBaseline) throw new Error('EDR_PERSISTENCE_ROLLBACK_UNSUPPORTED')
      return executor({ encryptedBlob: edrSignedBaseline.readRecoveryBlob(input.encryptedBlobRef) })
    },
  })
  const coordinator = new EdrResponseCoordinator({
    store: edrResponseStore,
    getPolicy: () => runtime.getPolicy(),
    getIncident: (id) => runtime.getIncident(id),
    getFinding: (id) => runtime.getFinding(id),
    getCapabilities: () => runtime.getStatus().capabilities,
    execute: executeEdrResponse,
    audit: (observation: EdrObservation) => runtime.recordResponseObservation(observation),
  })
  edrResponseAdapter = new EdrResponseAdapter({
    coordinator,
    getPolicy: () => runtime.getPolicy(),
    getIncidents: () => runtime.getIncidents(10_000),
    getProcessTreeTargets: (processKey, maxTargets) => runtime.getProcessTreeTargets(processKey, maxTargets),
    onResponse: (record, finding) => {
      runtime.attachResponse(record.incidentId, record.responseId)
      appendBounded(brokerEdrResponseEvents, [{ record, finding, timestampMs: Date.now() }])
      addonDebugLog('edr', `response action=${record.action} state=${record.state} rule=${finding.ruleId} response=${record.responseId}`)
    },
  })
  const addon = getAddon()
  runtime.setCapability('process_response', addon?.edr?.response_executor?.executeProcessAction ? 'active' : 'unsupported',
    addon?.edr?.response_executor?.executeProcessAction ? 'Native PID and create-time response executor ready' : 'Native process response unavailable')
  runtime.setCapability('file_quarantine', 'active', 'Identity-revalidated durable quarantine executor ready')
  runtime.setCapability('network_isolation', addon?.edr?.response_channel?.setNetworkIsolation ? 'active' : 'unsupported',
    addon?.edr?.response_channel?.setNetworkIsolation ? 'Kernel network isolation response channel ready' : 'Kernel network isolation unavailable')
  runtime.setCapability('persistence_recovery',
    addon?.edr?.response_executor?.rollbackPersistence && edrSignedBaseline ? 'active' : 'unsupported',
    addon?.edr?.response_executor?.rollbackPersistence && edrSignedBaseline
      ? 'Native DPAPI-bound persistence value and ACL rollback adapter ready; full-key deletion requires a complete subtree snapshot'
      : 'Native persistence rollback unavailable')
  const health = edrResponseStore.health()
  runtime.setCapability('response_store', health.state, health.details)
}

function startEdrRuntime(storageRoot?: string): void {
  if (edrRuntime) return
  edrIngestion = new EdrIngestion()
  edrRuntime = new EdrRuntime({
    processProvider: () => {
      const sensor = getAddon()?.edr?.process_sensor
      if (!sensor?.enumerateProcesses) throw new Error('EDR_PROCESS_SENSOR_UNAVAILABLE')
      return sensor.enumerateProcesses()
    },
    storageRoot,
    identityResolver: (pid, processName, createTimeMs) => resolveProcessIdentity(pid, processName, createTimeMs),
    fileIdentityResolver: (path) => resolveFileIdentity(path),
  })
  const responseRoot = storageRoot || join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'edr')
  const localSensorAddon = getAddon()?.edr?.local_sensor
  try {
    edrSignedBaseline = localSensorAddon?.sealBaselineKey && localSensorAddon?.unsealBaselineKey
      ? new EdrSignedBaselineStore(join(responseRoot, 'signed-baseline'), {
        sealKey: (value) => Buffer.from(localSensorAddon.sealBaselineKey(value)).toString('base64'),
        unsealKey: (value) => Buffer.from(localSensorAddon.unsealBaselineKey(Buffer.from(value, 'base64'))),
      })
      : null
  } catch (error: any) {
    edrSignedBaseline = null
    edrRuntime.setCapability('signed_persistence_baseline', 'degraded',
      `Signed baseline initialization failed without stopping the broker: ${error?.message || String(error)}`)
  }
  startEdrResponses(responseRoot)
  edrRuntime.setCapability('event_transport', 'unsupported', 'Waiting for the EDR V2 driver transport')
  edrRuntime.start()
  const unsupportedSnapshot = (details: string): EdrLocalSensorSnapshot => ({
    tasks: { state: 'unsupported', details, items: [] },
    wmi: { state: 'unsupported', details, items: [] },
    accounts: { state: 'unsupported', details, items: [] },
    persistence: { state: 'unsupported', details, items: [] },
  })
  edrLocalSensors = new EdrLocalSensors({
    capture: async () => {
      const capture = getAddon()?.edr?.local_sensor?.captureSnapshot
      return capture
        ? capture({ includeRecoveryBlobs: !edrSignedBaseline?.load() })
        : unsupportedSnapshot('EDR native local sensor is unavailable')
    },
    setCapability: (id, state, details) => edrRuntime?.setCapability(id, state, details),
    resolveProcessKey: (pid, timestampMs) => edrRuntime?.resolveProcessKey(pid, timestampMs) || null,
    baselineStore: edrSignedBaseline || undefined,
    resolvePersistenceActor: (id, family, timestampMs) =>
      edrRuntime?.resolvePersistenceActor(id, family, timestampMs) || null,
  })
  edrLocalSensors.start((observations) => {
    const runtime = edrRuntime
    if (!runtime) return
    for (const observation of observations) logEdrFindings(runtime.ingestLocalObservation(observation))
  })
}

function respond(socket: Socket, response: BrokerResponse): void {
  socket.end(`${JSON.stringify(response)}\n`)
}

function handleConnection(socket: Socket): void {
  socket.setEncoding('utf8')
  let input = ''
  let handled = false
  const timeout = setTimeout(() => socket.destroy(), 10_000)
  const finishConnection = () => clearTimeout(timeout)
  socket.once('error', (error: NodeJS.ErrnoException) => {
    finishConnection()
    if (!['ECONNRESET', 'EPIPE'].includes(error.code || '')) {
      console.warn('[broker] client pipe error:', error.message)
    }
  })
  socket.once('close', finishConnection)
  socket.once('end', finishConnection)
  socket.on('data', (chunk) => {
    if (handled) return
    input += chunk
    if (input.length > 1024 * 1024) {
      handled = true
      clearTimeout(timeout)
      socket.destroy()
      return
    }
    const newline = input.indexOf('\n')
    if (newline < 0) return
    handled = true
    clearTimeout(timeout)
    let request: BrokerRequest
    try {
      request = JSON.parse(input.slice(0, newline))
    } catch {
      respond(socket, { version: BROKER_PROTOCOL_VERSION, id: '', success: false, error: 'INVALID_JSON' })
      return
    }
    void dispatch(request).then(
      (result) => respond(socket, { version: BROKER_PROTOCOL_VERSION, id: request.id, success: true, result }),
      (error: any) => respond(socket, {
        version: BROKER_PROTOCOL_VERSION,
        id: request.id,
        success: false,
        error: error?.message || String(error),
      }),
    )
  })
}

export async function startSystemBroker(): Promise<void> {
  if (brokerServer) return
  if (isPackagedRuntime() && !isRunningAsLocalSystem()) {
    throw new Error('SYSTEM_BROKER_REQUIRES_LOCAL_SYSTEM')
  }
  const packaged = isPackagedRuntime()
  if (packaged) initializeManagedStorage(brokerQuarantineRoot())
  initializePolicyStore()
  const edrStorageRoot = process.env.PS_EDR_STORAGE_ROOT || (packaged
    ? join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'edr')
    : join(process.cwd(), '.personalsafer-dev', 'edr'))
  startEdrRuntime(edrStorageRoot)
  startedAt = Date.now()
  const server = createServer(handleConnection)
  brokerServer = server
  server.on('error', (error) => console.error('[broker] pipe error:', error))
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve)
      server.once('error', reject)
      server.listen(BROKER_PIPE_PATH)
    })
  } catch (error) {
    brokerServer = null
    edrRuntime?.stop()
    edrRuntime = null
    edrIngestion = null
    edrLocalSensors?.stop()
    edrLocalSensors = null
    try { server.close() } catch {}
    throw error
  }
  console.log(`[broker] listening on ${BROKER_PIPE_PATH}`)
  try {
    if (packaged) {
      const cacheRestore = restoreCachedPolicyFromSource()
      if (cacheRestore.error) console.warn('[broker] policy source cache restore failed:', cacheRestore.error)
      if (cacheRestore.edrPolicy) requireEdrRuntime().setPolicy(cacheRestore.edrPolicy)
      loadAndRestore(true)
    }
  } catch (error: any) {
    console.error('[broker] startup restore failed:', error?.message || error)
  }
  startPolicySource(async (policy, signedEdrPolicy) => {
    const { addon, kernel } = requireKernel()
    const result = applyPolicyToKernel(addon, policy, signedEdrPolicy)
    if (!result.success) throw new Error(result.error || 'POLICY_SOURCE_APPLY_FAILED')
    if (signedEdrPolicy) requireEdrRuntime().setPolicy(signedEdrPolicy)
    invalidateFileVerdicts()
    kernel.sendContentHeartbeat?.(policy.policyGeneration)
    addonDebugLog('broker', `central policy applied generation=${policy.policyGeneration}`)
  })
}

export async function stopSystemBroker(): Promise<void> {
  edrLocalSensors?.stop()
  edrLocalSensors = null
  edrRuntime?.stop()
  edrRuntime = null
  edrIngestion = null
  edrResponseAdapter = null
  edrResponseStore = null
  edrRecoveryExecutor = null
  try { await edrResponseQueue } catch {}
  edrResponseQueue = Promise.resolve()
  const server = brokerServer
  brokerServer = null
  if (!server) return
  eventPumpActive = false
  stopPolicySource()
  await new Promise<void>((resolve) => server.close(() => resolve()))
  if (eventPumpPromise) {
    try { await eventPumpPromise } catch {}
    eventPumpPromise = null
  }
  try { getAddon()?.dlp?.kernel_comm?.disconnect?.() } catch {}
}
