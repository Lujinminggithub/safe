import { app } from 'electron'
import { createServer, type Server, type Socket } from 'node:net'
import { join } from 'node:path'
import { mkdirSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { BROKER_PIPE_PATH, BROKER_PROTOCOL_VERSION, type BrokerRequest, type BrokerResponse } from './broker_protocol'
import { getAddon, isAddonLoaded } from './native_loader'
import { applyPolicyToKernel, getPersistedPolicy, initializePolicyStore, normalizePolicy, persistPolicy, preparePolicyUpdate } from './policy_store'
import { getTrustedUnlockInfo, trustedUnlock } from './trusted_unlock'
import { adjudicateFile, invalidateFileVerdicts } from './file_content_adjudicator'
import { processOutboundReady, pruneDeliveredTransactions, recoverOutboundTransactions } from './outbound_delivery'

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
      console.warn('[SystemBroker] file adjudication failed:', error)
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
  return app.isPackaged ? join(process.resourcesPath, 'driver', 'PersonalSafer.sys') : undefined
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
  }).catch((error) => console.warn('[SystemBroker] outbound recovery failed:', error))
}

function scheduleAdjudication(addon: any, kernel: any, event: any): void {
  if (event?.type === 'file_outbound_ready') {
    deliveryQueue = deliveryQueue.then(async () => {
      const result = await processOutboundReady(addon, event)
      appendBounded(brokerFileEvents, [result.auditEvent])
    }).catch((error) => console.warn('[SystemBroker] outbound delivery failed:', error))
    return
  }
  if (!event?.fileName || event.direction !== 'outbound' || event.channel !== 'vmware' ||
      event.type !== 'file_read') return
  enqueueRealtimeScan(async () => {
    let verdict = await adjudicateFile(event.fileName, event.channel || 'local')
    if (verdict?.evidence?.sourceIdentity) {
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
    }
    const submission = verdict ? {
      ...verdict,
      fileSize: Number(event.fileSize) >>> 0,
      fileSizeHigh: Number(event.fileSizeHigh) >>> 0,
      lastWriteTimeLow: Number(event.lastWriteTimeLow) >>> 0,
      lastWriteTimeHigh: Number(event.lastWriteTimeHigh) >>> 0,
    } : null
    if (submission && !kernel.submitFileVerdict?.(submission)) {
      console.warn('[SystemBroker] kernel rejected file verdict:', submission.fileName)
    }
  })
}

function startBrokerEventPump(kernel: any): void {
  if (eventPumpActive) return
  eventPumpActive = true
  eventPumpPromise = (async () => {
    while (eventPumpActive) {
      try {
        kernel.sendContentHeartbeat?.(getPersistedPolicy().policyGeneration)
      } catch {}
      try { await kernel.waitForEvents?.(1000) } catch {}
      if (!eventPumpActive) break
      try {
        for (let i = 0; i < 8; ++i) {
          const batch = kernel.readFileEventsBatch?.()
          if (!batch?.hasEvent || !Array.isArray(batch.events)) break
          appendBounded(brokerFileEvents, batch.events)
          const addon = getAddon()
          for (const event of batch.events) scheduleAdjudication(addon, kernel, event)
        }
        for (let i = 0; i < 8; ++i) {
          const batch = kernel.readNetEventsBatch?.()
          if (!batch?.hasEvent || !Array.isArray(batch.events)) break
          appendBounded(brokerNetEvents, batch.events)
        }
      } catch (error) {
        console.warn('[SystemBroker] event drain failed:', error)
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
      setTimeout(() => app.quit(), 50)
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
  if (app.isPackaged && !isRunningAsLocalSystem()) {
    throw new Error('SYSTEM_BROKER_REQUIRES_LOCAL_SYSTEM')
  }
  initializePolicyStore()
  startedAt = Date.now()
  try {
    if (app.isPackaged) loadAndRestore()
  } catch (error: any) {
    console.error('[SystemBroker] startup restore failed:', error?.message || error)
  }
  brokerServer = createServer(handleConnection)
  brokerServer.on('error', (error) => console.error('[SystemBroker] pipe error:', error))
  await new Promise<void>((resolve, reject) => {
    brokerServer!.once('listening', resolve)
    brokerServer!.once('error', reject)
    brokerServer!.listen(BROKER_PIPE_PATH)
  })
  console.log(`[SystemBroker] listening on ${BROKER_PIPE_PATH}`)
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
