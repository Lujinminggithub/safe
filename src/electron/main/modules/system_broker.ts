import { createServer, type Server, type Socket } from 'node:net'
import { join } from 'node:path'
import { mkdirSync } from 'node:fs'
import { unlink } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import { BROKER_PIPE_PATH, BROKER_PROTOCOL_VERSION, type BrokerRequest, type BrokerResponse } from './broker_protocol'
import { getAddon, isAddonLoaded } from './native_loader'
import { applyPolicyToKernel, getPersistedPolicy, initializePolicyStore, normalizePolicy, persistPolicy, preparePolicyUpdate } from './policy_store'
import { getTrustedUnlockInfo, trustedUnlock } from './trusted_unlock'
import { adjudicateFile, invalidateFileVerdicts } from './file_content_adjudicator'
import { processOutboundReady, pruneDeliveredTransactions, recoverOutboundTransactions } from './outbound_delivery'
import { isPackagedRuntime, quitRuntime, runtimeResourcesPath } from './runtime'

let brokerServer: Server | null = null
let startedAt = 0
let eventPumpActive = false
let eventPumpPromise: Promise<void> | null = null
let deliveryQueue: Promise<void> = Promise.resolve()
const realtimeScanTasks: Array<() => Promise<void>> = []
let activeRealtimeScans = 0
const MAX_REALTIME_SCANS = 2
let localSystemIdentity: boolean | null = null
let recoveryStarted = false
const brokerFileEvents: any[] = []
const brokerNetEvents: any[] = []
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
const channels = ['unknown', 'local', 'vmware', 'network_share', 'removable']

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

function pumpRealtimeScans(): void {
  while (activeRealtimeScans < MAX_REALTIME_SCANS && realtimeScanTasks.length > 0) {
    const task = realtimeScanTasks.shift()!
    activeRealtimeScans++
    void task().catch((error) => {
      console.warn('[fileaudit] file adjudication failed:', error)
    }).finally(() => {
      activeRealtimeScans--
      pumpRealtimeScans()
    })
  }
}

function enqueueRealtimeScan(task: () => Promise<void>): void {
  realtimeScanTasks.push(task)
  pumpRealtimeScans()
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
  const managedDirectories = [
    join(quarantineRoot, 'OutboundStaging'),
    join(quarantineRoot, 'Blocked'),
    join(dataRoot, 'OutboundTransactions'),
  ]
  for (const directory of managedDirectories) mkdirSync(directory, { recursive: true })
  if (!isRunningAsLocalSystem()) throw new Error('MANAGED_STORAGE_REQUIRES_LOCAL_SYSTEM')

  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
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

function loadAndRestore(): any {
  const addon = getAddon()
  if (!addon || !isAddonLoaded()) throw new Error('NATIVE_ADDON_UNAVAILABLE')
  const quarantineRoot = join(
    process.env.ProgramData || 'C:\\ProgramData',
    'PersonalSafer',
    'Quarantine',
  )
  initializeManagedStorage(quarantineRoot)
  const loadResult = addon.dlp.driver_loader.load(driverPath())
  if (!loadResult?.success) throw new Error(loadResult?.error || 'DRIVER_LOAD_FAILED')
  const { kernel } = requireKernel()
  if (!kernel.initializeProtection?.()) throw new Error('PROTECTION_INITIALIZATION_FAILED')
  if (!kernel.setQuarantineConfig?.({
    enabled: true,
    rootDirectory: `\\??\\${quarantineRoot}`,
  })) throw new Error('QUARANTINE_INITIALIZATION_FAILED')
  const policyResult = applyPolicyToKernel(addon, getPersistedPolicy())
  if (!policyResult.success) throw new Error(policyResult.error || 'POLICY_RESTORE_FAILED')
  startBrokerEventPump(kernel)
  scheduleRecovery(addon)
  return { ...loadResult, policy: getPersistedPolicy() }
}

function appendBounded(target: any[], values: any[]): void {
  target.push(...values)
  if (target.length > MAX_BROKER_EVENTS) target.splice(0, target.length - MAX_BROKER_EVENTS)
}

function scheduleRecovery(addon: any): void {
  if (recoveryStarted) return
  recoveryStarted = true
  deliveryQueue = deliveryQueue.then(async () => {
    const recovered = await recoverOutboundTransactions(addon)
    appendBounded(brokerFileEvents, recovered.map((item) => item.auditEvent))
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
      appendBounded(brokerFileEvents, [result.auditEvent])
    }).catch((error) => console.warn('[broker] outbound delivery failed:', error))
    return
  }
  const inboundReady = event?.type === 'file_inbound_ready'
  if (!event?.fileName || event.channel !== 'vmware' ||
      (!inboundReady && event.type !== 'file_read')) return
  enqueueRealtimeScan(async () => {
    const scanPath = scanPathForRawPath(event.rawFileName || event.fileName)
    console.log(`[fileaudit] scan request direction=${event.direction} channel=${event.channel} path=${scanPath}`)
    addonDebugLog('fileaudit', `scan request direction=${event.direction} channel=${event.channel} path=${scanPath}`)
    let verdict = await adjudicateFile(scanPath, event.channel || 'local')
    if (!inboundReady && verdict?.evidence?.sourceIdentity) {
      const identity = verdict.evidence.sourceIdentity
      const size = (BigInt(Number(event.fileSizeHigh) >>> 0) << 32n) |
        BigInt(Number(event.fileSize) >>> 0)
      const lastWrite = (BigInt(Number(event.lastWriteTimeHigh) >>> 0) << 32n) |
        BigInt(Number(event.lastWriteTimeLow) >>> 0)
      if (BigInt(identity.size) !== size || BigInt(identity.lastWriteFileTime) !== lastWrite) {
        const failureAction = getPersistedPolicy().fileContentInspection
          ?.failureModeByChannel?.vmware || 'block'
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
      appendBounded(brokerFileEvents, [{
        type: 'content_scan',
        action: verdict.action,
        fileName: verdict.fileName,
        processId: event.processId || event.pid || 0,
        processName: event.processName || '',
        channel: event.channel || 'local',
        timestamp: new Date().toISOString(),
        timestampMs: Date.now(),
        details: {
          sha256: verdict.evidence.sha256,
          detectedType: verdict.evidence.detectedType,
          matches: verdict.evidence.matches,
          classification: verdict.evidence.classification,
          warnings: verdict.evidence.warnings,
          metrics: verdict.evidence.metrics,
        },
      }])
    } else if (inboundReady && verdict) {
      appendBounded(brokerFileEvents, [{
        type: 'content_scan',
        action: verdict.action,
        fileName: event.fileName,
        processId: event.processId || event.pid || 0,
        processName: event.processName || '',
        channel: event.channel || 'vmware',
        timestamp: new Date().toISOString(),
        timestampMs: Date.now(),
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
    if (inboundReady && verdict && (verdict.action === 'block' || verdict.action === 'blocked' || verdict.action === 'quarantine' || verdict.action === 'quarantined')) {
      await removeBlockedInboundFile(scanPath)
    } else if (submission && !kernel.submitFileVerdict?.(submission)) {
      console.warn('[fileaudit] kernel rejected file verdict:', submission.fileName)
    }
  })
}

function startBrokerEventPump(kernel: any): void {
  if (eventPumpActive) return
  eventPumpActive = true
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
        if (firstDrain) console.log('[broker] first raw file-event drain started')
        for (let i = 0; i < 64; ++i) {
          const rawEvent = kernel.readFileEventRaw?.()
          if (!rawEvent) break
          const event = parseRawFileEvent(rawEvent)
          if (!event) throw new Error('INVALID_RAW_FILE_EVENT_ABI')
          appendBounded(brokerFileEvents, [event])
          const addon = getAddon()
          scheduleAdjudication(addon, kernel, event)
        }
        if (firstDrain) console.log('[broker] first raw file-event drain completed')
        for (let i = 0; i < 32; ++i) {
          const rawEvent = kernel.readNetEventRaw?.()
          if (!rawEvent) break
          const event = parseRawNetEvent(rawEvent)
          if (!event) throw new Error('INVALID_RAW_NET_EVENT_ABI')
          appendBounded(brokerNetEvents, [event])
        }
        if (firstDrain) console.log('[broker] first raw network-event drain completed')
        firstDrain = false
      } catch (error) {
        console.warn('[broker] event drain failed:', error)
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
      }
    }
    case 'driver.load':
      return loadAndRestore()
    case 'driver.unload': {
      const { addon, kernel } = requireKernel()
      trustedUnlock(kernel, Number(request.params?.ttlSeconds) || 120)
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
      }
    }
    case 'policy.set': {
      const { addon } = requireKernel()
      const candidate = preparePolicyUpdate(request.params?.policy)
      const result = applyPolicyToKernel(addon, candidate)
      if (!result.success) throw new Error(result.error || 'POLICY_UPDATE_FAILED')
      const persisted = persistPolicy({
        ...candidate,
        ...(result.policy || {}),
        fileContentInspection: candidate.fileContentInspection,
      })
      invalidateFileVerdicts()
      requireKernel().kernel.sendContentHeartbeat?.(persisted.policyGeneration)
      return { ...result, policy: persisted }
    }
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
      trustedUnlock(kernel, Number(request.params?.ttlSeconds) || 120)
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
      return { fileEvents, netEvents }
    }
    case 'file.submitVerdict': {
      const ok = requireKernel().kernel.submitFileVerdict?.(request.params?.verdict)
      if (!ok) throw new Error('FILE_VERDICT_REJECTED')
      return { success: true }
    }
    case 'service.shutdown':
      setTimeout(() => quitRuntime(), 50)
      return { stopping: true }
    default:
      throw new Error('BROKER_METHOD_NOT_ALLOWED')
  }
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
  initializePolicyStore()
  startedAt = Date.now()
  brokerServer = createServer(handleConnection)
  brokerServer.on('error', (error) => console.error('[broker] pipe error:', error))
  await new Promise<void>((resolve, reject) => {
    brokerServer!.once('listening', resolve)
    brokerServer!.once('error', reject)
    brokerServer!.listen(BROKER_PIPE_PATH)
  })
  console.log(`[broker] listening on ${BROKER_PIPE_PATH}`)
  try {
    if (isPackagedRuntime()) loadAndRestore()
  } catch (error: any) {
    console.error('[broker] startup restore failed:', error?.message || error)
  }
}

export async function stopSystemBroker(): Promise<void> {
  const server = brokerServer
  brokerServer = null
  if (!server) return
  eventPumpActive = false
  await new Promise<void>((resolve) => server.close(() => resolve()))
  if (eventPumpPromise) {
    try { await eventPumpPromise } catch {}
    eventPumpPromise = null
  }
  try { getAddon()?.dlp?.kernel_comm?.disconnect?.() } catch {}
}
