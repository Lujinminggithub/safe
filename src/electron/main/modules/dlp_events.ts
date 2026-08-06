/**
 * dlp_events.ts - polling and in-memory buffering of DLP events
 */
import { getAddon, isAddonLoaded } from './native_loader'
import { app } from 'electron'
import { requestBroker } from './broker_client'
import { gunzipSync, inflateSync } from 'node:zlib'
import { dirname, join } from 'node:path'
import { recordQuarantineCatalogEntry } from './quarantine_catalog'
import { showDlpTip } from './dlp_tip'
import { resolveProcessIdentity } from './process_identity'
import { getPersistedPolicy } from './policy_store'
import { runtimeExecutablePath } from './runtime'
import {
  appendPersistentEvent,
  clearPersistentEventQueue,
  compactPersistentEventQueue,
  createPersistedEvent,
  getPersistentEventQueueInfo,
  getPersistentEventQueueStats,
  initializePersistentEventQueue,
  leasePendingEvents,
  PersistedDlpEvent,
  PersistedSinkDeliveryStatus,
  updatePersistentEventState,
} from './persistent_event_queue'

export interface DlpEvent {
  id: number
  type: string
  action: string
  processName: string
  pid: number
  timestamp: string
  details: string
}

const MAX_EVENTS = 5000
const events: PersistedDlpEvent[] = []
let nextId = 1
let pollingActive = false
let pollLoopPromise: Promise<void> | null = null
let persistenceInitialized = false
const alertCooldowns = new Map<string, number>()

function isBlockingAction(action: string): boolean {
  return ['block', 'blocked', 'quarantine', 'quarantined'].includes(action.toLowerCase())
}

function blockedAlertForEvent(event: PersistedDlpEvent): { title: string; message: string; moduleName: string } {
  const endpoint = event.type.split('_', 1)[0]
  if (['usb', 'clipboard', 'print', 'screenshot', 'registry'].includes(endpoint)) {
    return {
      title: '终端操作已阻止',
      message: `PersonalSafer 已按 DLP 策略阻止操作。\n应用：${event.processName}\n${event.details}`,
      moduleName: endpoint,
    }
  }
  const isNetwork = event.type.includes('network') || event.type.includes('http') ||
    event.type.includes('sni') || event.details.startsWith('domain:')
  if (isNetwork) {
    return {
      title: '网络外发已阻止',
      message: `PersonalSafer 已按 DLP 策略阻止网络外发。\n应用：${event.processName}\n${event.details}`,
      moduleName: 'netproxy',
    }
  }
  if (event.type !== 'content_scan' && event.type !== 'file_outbound_ready') {
    return {
      title: '文件操作已阻止',
      message: `PersonalSafer 已按文件保护策略阻止了操作。\n应用：${event.processName}\n${event.details}`,
      moduleName: 'fileaudit',
    }
  }
  return {
    title: '敏感文件外发已阻止',
    message: `PersonalSafer 检测到敏感内容并阻止了文件外发。\n应用：${event.processName}\n${event.details}`,
    moduleName: 'fileaudit',
  }
}

function emitBlockedAlert(event: PersistedDlpEvent): void {
  if (!isBlockingAction(event.action)) return
  const now = Date.now()
  const networkEvent = event.type.includes('network') || event.type.includes('http') ||
    event.type.includes('sni') || event.details.startsWith('domain:')
  const rule = event.details.match(/(?:^| \| )RULE ([^|]+)/)?.[1]?.trim() || event.details
  const key = networkEvent
    ? `network|${event.pid}|${event.processName.toLowerCase()}|${rule}`
    : `${event.type}|${event.details}`
  const cooldownMs = networkEvent ? 30_000 : 5_000
  if (now - (alertCooldowns.get(key) || 0) < cooldownMs) return
  alertCooldowns.set(key, now)
  if (alertCooldowns.size > 512) {
    for (const [storedKey, timestamp] of alertCooldowns) {
      if (now - timestamp > 60_000) alertCooldowns.delete(storedKey)
    }
  }

  const alert = blockedAlertForEvent(event)
  try {
    getAddon()?.debugLog?.(alert.moduleName,
      `blocked type=${event.type} process=${event.processName} details=${event.details}`)
  } catch {}

  showDlpTip({ title: alert.title, message: alert.message, durationSeconds: 30 })
}

function push(e: PersistedDlpEvent): void {
  events.push(e)
  if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS)
  if (persistenceInitialized) {
    appendPersistentEvent(e, events, nextId, MAX_EVENTS)
  }
  emitBlockedAlert(e)
}

function normalizeProcessName(ev: any): string {
  if (ev?.processName) return ev.processName
  if (ev?.processId === 0 || ev?.processId === 4) return 'System'
  return 'unknown'
}

function toIsoTimestamp(ev: any): string {
  if (typeof ev?.timestampMs === 'number' && Number.isFinite(ev.timestampMs) && ev.timestampMs > 0) {
    return new Date(ev.timestampMs).toISOString()
  }
  return new Date().toISOString()
}

function normalizeFilePath(addon: any, value: unknown): string {
  const path = typeof value === 'string' ? value : ''
  if (!path) return ''
  try {
    const normalized = addon?.dlp?.kernel_comm?.normalizeFilePath?.(path)
    return typeof normalized === 'string' && normalized ? normalized : path
  } catch {
    return path
  }
}

function normalizeFileDetails(addon: any, details: string): string {
  const contextIndex = details.indexOf(' | ')
  if (contextIndex >= 0 && !details.startsWith('domain:')) {
    return `${normalizeFilePath(addon, details.slice(0, contextIndex))}${details.slice(contextIndex)}`
  }
  const marker = ' | QUARANTINE '
  const markerIndex = details.indexOf(marker)
  if (markerIndex < 0) return normalizeFilePath(addon, details)
  return `${normalizeFilePath(addon, details.slice(0, markerIndex))}${marker}${normalizeFilePath(addon, details.slice(markerIndex + marker.length))}`
}

function isInternalAuditPath(path: string): boolean {
  if (!path) return false
  const normalized = path.replace(/\//g, '\\').toLowerCase()
  const queueDirectory = getPersistentEventQueueInfo().directory
    .replace(/\//g, '\\')
    .replace(/\\+$/, '')
    .toLowerCase()
  const userDataDirectory = dirname(queueDirectory).replace(/\\+$/, '')
  const programDataDirectory = join(
    process.env.ProgramData || 'C:\\ProgramData',
    'PersonalSafer'
  ).replace(/\//g, '\\').replace(/\\+$/, '').toLowerCase()
  return normalized === userDataDirectory ||
    normalized.startsWith(`${userDataDirectory}\\`) ||
    normalized === programDataDirectory ||
    normalized.startsWith(`${programDataDirectory}\\`) ||
    normalized.includes('\\personalsafer\\dlp-queue\\')
}

function isInternalFileDetails(details: string): boolean {
  const marker = ' | QUARANTINE '
  const originalPath = details.split(marker, 1)[0]
  return isInternalAuditPath(originalPath)
}

function isPersonalSaferProcess(processName: string): boolean {
  const normalized = processName.replace(/\//g, '\\').toLowerCase()
  return normalized === 'personalsafer.exe' || normalized.endsWith('\\personalsafer.exe')
}

function isInstallDirectoryPath(path: string): boolean {
  if (!path) return false
  const normalized = path.replace(/\//g, '\\').toLowerCase()
  try {
    const installDirectory = dirname(runtimeExecutablePath())
      .replace(/\//g, '\\')
      .replace(/\\+$/, '')
      .toLowerCase()
    return normalized === installDirectory || normalized.startsWith(`${installDirectory}\\`)
  } catch {
    return false
  }
}

function mirrorFileAudit(addon: any, ev: any, processName: string, fileName: string): void {
  try {
    addon?.audit?.file_audit?.logEvent?.(
      ev.type === 'file_write' ? 1 :
      ev.type === 'file_delete' ? 2 :
      ev.type === 'file_rename' ? 3 : 0,
      processName,
      fileName,
      ev.processId || 0,
      ev.action || 'logged',
      ev.timestampMs || 0
    )
  } catch {}
}

function mirrorNetAudit(addon: any, ev: any, processName: string): void {
  const eventType =
    ev.type === 'http_request' ? 7 :
    ev.type === 'http_response' ? 8 :
    ev.type === 'ftp_command' ? 9 :
    ev.type === 'sni_capture' ? 12 :
    ev.type === 'network_disconnect' ? 6 : 6
  try {
    addon?.audit?.net_audit?.logEvent?.(
      eventType,
      processName,
      ev.url || ev.sniDomain || `${ev.remoteAddress || ''}:${ev.remotePort || 0}`,
      ev.processId || 0,
      ev.remotePort || 0,
      ev.localPort || 0,
      ev.protocol || 0,
      ev.action || 'logged',
      ev.timestampMs || 0
    )
  } catch {}
}

function decodeCompressedHttpBody(ev: any): string | null {
  if (!ev?.bodyPreview || !ev?.contentEncoding || !ev?.url?.startsWith?.('BODY ')) {
    return null
  }

  try {
    const body = Buffer.isBuffer(ev.bodyPreview) ? ev.bodyPreview : Buffer.from(ev.bodyPreview)
    const encoding = String(ev.contentEncoding).toLowerCase()
    let decoded: Buffer
    if (encoding === 'gzip') decoded = gunzipSync(body)
    else if (encoding === 'deflate') decoded = inflateSync(body)
    else return null
    const text = decoded.toString('utf8').replace(/\s+/g, ' ').trim()
    return text ? `${ev.url} | DECODED ${text.slice(0, 512)}` : null
  } catch {
    return null
  }
}

function recordFileEvent(addon: any, ev: any): void {
  const processName = normalizeProcessName(ev)
  const originalPath = normalizeFilePath(addon, ev.originalFileName || ev.fileName || '')
  if (isPersonalSaferProcess(processName) &&
      (isInternalAuditPath(originalPath) || isInstallDirectoryPath(originalPath))) return
  const quarantinePath = normalizeFilePath(addon, ev.quarantineFileName || '')
  const pathDetails = quarantinePath
    ? `${originalPath} | QUARANTINE ${quarantinePath}`
    : originalPath
  const contextDetails = ev.channel && ev.channel !== 'local'
    ? ` | CHANNEL ${ev.channel} | DIRECTION ${ev.direction || 'unknown'}`
    : ''
  const evidenceDetails = ev?.details && typeof ev.details === 'object'
    ? [
      ev.details.reason ? `RULE ${ev.details.reason}` : '',
      ev.details.identity?.userName || ev.details.identity?.userSid
        ? `USER ${ev.details.identity.userName || ev.details.identity.userSid}` : '',
      ev.details.identity?.publisher ? `PUBLISHER ${ev.details.identity.publisher}` : '',
    ].filter(Boolean).map((value) => ` | ${value}`).join('')
    : ''
  const details = `${pathDetails}${contextDetails}${evidenceDetails}`
  if (isInternalFileDetails(details)) return

  mirrorFileAudit(addon, ev, processName, originalPath)
  const timestamp = toIsoTimestamp(ev)
  if (quarantinePath) {
    recordQuarantineCatalogEntry({
      originalPath,
      quarantinePath,
      processName,
      pid: ev.processId || 0,
      eventType: ev.type || 'file_write',
      action: ev.action || 'quarantined',
      timestamp,
    })
  }
  push(createPersistedEvent({
    id: nextId++,
    type: ev.type || 'file_create',
    action: ev.action || 'logged',
    processName,
    pid: ev.processId || 0,
    timestamp,
    details,
  }))
}

function recordNetEvent(addon: any, ev: any): void {
  const addr = `${ev.remoteAddress || ''}:${ev.remotePort || 0}`
  const decodedBody = decodeCompressedHttpBody(ev)
  if (decodedBody) {
    ev.url = decodedBody
  }
  const reportedProcessName = normalizeProcessName(ev)
  const identity = resolveProcessIdentity(Number(ev.processId) || 0,
    reportedProcessName === 'unknown' ? '' : reportedProcessName)
  const processName = reportedProcessName === 'unknown' && identity.processName
    ? identity.processName : reportedProcessName
  const target = ev.url || ev.sniDomain || addr
  const persistedPolicy = getPersistedPolicy()
  const applicationControl = persistedPolicy.applicationControl
  const lowerProcess = processName.toLowerCase()
  const matchedRule = Array.isArray(persistedPolicy.processBlacklist) &&
      persistedPolicy.processBlacklist.some((name: string) => name.toLowerCase() === lowerProcess)
    ? `process-control:${processName}`
    : Number(ev.protocol) === 17 && Number(ev.remotePort) === 443 &&
        persistedPolicy.blockedDomains?.length > 0
      ? 'domain-inspection:quic-fallback'
      : applicationControl?.imNetworkFallbackBlock &&
      applicationControl.imProcessNames.some((name: string) => name.toLowerCase() === lowerProcess)
        ? 'application-control:im-network-fallback'
        : applicationControl?.cloudNetworkFallbackBlock &&
            applicationControl.cloudProcessNames.some((name: string) => name.toLowerCase() === lowerProcess)
          ? 'application-control:cloud-network-fallback'
          : 'kernel-network-policy'
  const details = [
    `TARGET ${target}`,
    isBlockingAction(String(ev.action || '')) ? `RULE ${matchedRule}` : '',
    identity.userName || identity.userSid ? `USER ${identity.userName || identity.userSid}` : '',
    identity.publisher ? `PUBLISHER ${identity.publisher}` : '',
  ].filter(Boolean).join(' | ')
  mirrorNetAudit(addon, ev, processName)
  push(createPersistedEvent({
    id: nextId++,
    type: ev.type || 'network_connect',
    action: ev.action || 'logged',
    processName,
    pid: ev.processId || 0,
    timestamp: toIsoTimestamp(ev),
    details,
  }))
}

let lastEdrTipMs = 0
let suppressedEdrTips = 0

function recordEdrResponseEvent(ev: any): void {
  const record = ev?.record || {}
  const finding = ev?.finding || {}
  const processName = String(finding.processName || 'unknown')
  const path = normalizeFilePath(getAddon(), String(record.target?.sourcePath || finding.target || ''))
  const targetDomain = String(record.target?.targetDomain || '')
  const details = [
    `APPLICATION ${processName}`,
    finding.evidence?.userName || finding.evidence?.userSid
      ? `USER ${finding.evidence.userName || finding.evidence.userSid}` : '',
    path ? `PATH ${path}` : '',
    `RULE ${finding.ruleId || 'unknown'}`,
    targetDomain ? `TARGET ${targetDomain}` : '',
    `INCIDENT ${record.incidentId || ''}`,
    `RESPONSE ${record.responseId || ''}`,
    record.errorCode ? `ERROR ${record.errorCode}` : '',
  ].filter(Boolean).join(' | ')
  push(createPersistedEvent({
    id: nextId++,
    type: 'edr_response',
    action: String(record.state || 'failed'),
    processName,
    pid: Number(finding.pid) || 0,
    timestamp: new Date(Number(ev?.timestampMs) || Date.now()).toISOString(),
    details,
  }))

  const now = Date.now()
  if (now - lastEdrTipMs < 5_000) {
    suppressedEdrTips++
    return
  }
  const aggregate = suppressedEdrTips > 0 ? `\n已聚合 ${suppressedEdrTips} 条近期响应通知。` : ''
  suppressedEdrTips = 0
  lastEdrTipMs = now
  showDlpTip({
    title: record.state === 'succeeded' ? 'PersonalSafer EDR 已执行防护' : 'PersonalSafer EDR 响应失败',
    message: `${details}${aggregate}`,
    durationSeconds: 30,
  })
}

function drainFileBatch(addon: any, kc: any): boolean {
  if (typeof kc.readFileEventsBatch !== 'function') {
    return false
  }

  let any = false
  for (let i = 0; i < 8; i++) {
    let batch: any
    try { batch = kc.readFileEventsBatch() } catch { break }
    if (!batch || !batch.hasEvent || !Array.isArray(batch.events) || batch.events.length === 0) break
    any = true
    for (const ev of batch.events) {
      recordFileEvent(addon, ev)
    }
  }
  return any
}

function drainNetBatch(addon: any, kc: any): boolean {
  if (typeof kc.readNetEventsBatch !== 'function') {
    return false
  }

  let any = false
  for (let i = 0; i < 8; i++) {
    let batch: any
    try { batch = kc.readNetEventsBatch() } catch { break }
    if (!batch || !batch.hasEvent || !Array.isArray(batch.events) || batch.events.length === 0) break
    any = true
    for (const ev of batch.events) {
      recordNetEvent(addon, ev)
    }
  }
  return any
}

function drainOnce(): boolean {
  const addon = getAddon()
  if (!addon || !isAddonLoaded()) return false
  const kc = addon.dlp.kernel_comm
  if (!kc) return false

  let drained = false

  if (!drainFileBatch(addon, kc)) {
    for (let i = 0; i < 64; i++) {
      let ev: any
      try { ev = kc.readFileEvent() } catch { break }
      if (!ev || !ev.hasEvent) break
      drained = true
      recordFileEvent(addon, ev)
    }
  } else drained = true

  if (!drainNetBatch(addon, kc)) {
    for (let i = 0; i < 32; i++) {
      let ev: any
      try { ev = kc.readNetEvent() } catch { break }
      if (!ev || !ev.hasEvent) break
      drained = true
      recordNetEvent(addon, ev)
    }
  } else drained = true
  return drained
}

async function drainBrokerOnce(): Promise<boolean> {
  const addon = getAddon()
  const batch = await requestBroker('events.read', undefined, 3_000)
  const fileEvents = Array.isArray(batch?.fileEvents) ? batch.fileEvents : []
  const netEvents = Array.isArray(batch?.netEvents) ? batch.netEvents : []
  const edrResponseEvents = Array.isArray(batch?.edrResponseEvents) ? batch.edrResponseEvents : []
  for (const event of fileEvents) recordFileEvent(addon, event)
  for (const event of netEvents) recordNetEvent(addon, event)
  for (const event of edrResponseEvents) recordEdrResponseEvent(event)
  return fileEvents.length > 0 || netEvents.length > 0 || edrResponseEvents.length > 0
}

export function recordExternalNetEvent(ev: any): void {
  const addon = getAddon()
  const processName = ev?.processName || 'local_proxy'
  mirrorNetAudit(addon, ev, processName)
  push(createPersistedEvent({
    id: nextId++,
    type: ev?.type || 'network_connect',
    action: ev?.action || 'logged',
    processName,
    pid: Number.isFinite(Number(ev?.processId)) ? Number(ev.processId) : process.pid,
    timestamp: ev?.timestamp || new Date().toISOString(),
    details: ev?.details || ev?.url || ev?.sniDomain || `${ev?.remoteAddress || ''}:${ev?.remotePort || 0}`,
  }))
}

export function recordExternalEndpointEvent(ev: any): void {
  push(createPersistedEvent({
    id: nextId++,
    type: String(ev?.type || 'endpoint_activity'),
    action: String(ev?.action || 'logged'),
    processName: String(ev?.processName || 'unknown'),
    pid: Number(ev?.processId) || 0,
    timestamp: ev?.timestamp || new Date().toISOString(),
    details: String(ev?.details || ''),
  }))
}

export function initializeEventPersistence(): void {
  if (persistenceInitialized) {
    return
  }

  const loaded = initializePersistentEventQueue(MAX_EVENTS)
  const addon = getAddon()
  const migratedEvents = loaded.events.flatMap((event) => {
    if (!event.type.startsWith('file')) return [event]
    const details = normalizeFileDetails(addon, event.details || '')
    return isInternalFileDetails(details) ? [] : [{ ...event, details }]
  })
  events.length = 0
  events.push(...migratedEvents)
  nextId = loaded.nextId
  persistenceInitialized = true
  if (migratedEvents.length !== loaded.events.length ||
      migratedEvents.some((event, index) => event.details !== loaded.events[index]?.details)) {
    compactPersistentEventQueue(events, nextId, MAX_EVENTS)
  }
}

export function flushEventPersistence(): void {
  if (!persistenceInitialized) {
    return
  }
  compactPersistentEventQueue(events, nextId, MAX_EVENTS)
}

export function getEventPersistenceInfo() {
  return getPersistentEventQueueInfo()
}

export function startEventPolling(intervalMs: number = 1000): void {
  if (pollingActive) return
  pollingActive = true
  pollLoopPromise = (async () => {
    while (pollingActive) {
      let drained = false
      try {
        if (app.isPackaged) {
          await new Promise((resolve) => setTimeout(resolve, Math.min(intervalMs, 500)))
          drained = await drainBrokerOnce()
        } else {
          const addon = getAddon()
          const kc = addon?.dlp?.kernel_comm
          if (addon && isAddonLoaded() && kc && typeof kc.waitForEvents === 'function') {
            await kc.waitForEvents(intervalMs)
          } else {
            await new Promise((resolve) => setTimeout(resolve, intervalMs))
          }
          if (pollingActive) drained = drainOnce()
        }
      } catch {
        await new Promise((resolve) => setTimeout(resolve, intervalMs))
      }

      if (!pollingActive) break
      if (drained) {
        await new Promise((resolve) => setTimeout(resolve, 10))
      }
    }
  })()
  console.log('[DlpEvents] polling started')
}

export async function stopEventPolling(): Promise<void> {
  pollingActive = false
  const pendingLoop = pollLoopPromise
  if (pendingLoop) {
    try {
      await pendingLoop
    } finally {
      if (pollLoopPromise === pendingLoop) {
        pollLoopPromise = null
      }
    }
  }
}

export function isPolling(): boolean {
  return pollingActive
}

export function getEvents(limit?: number): DlpEvent[] {
  const arr = events.slice().reverse()
  return typeof limit === 'number' ? arr.slice(0, limit) : arr
}

export function clearEvents(): void {
  events.length = 0
  nextId = 1
  clearPersistentEventQueue()
}

export function getStats() {
  let fileEvents = 0
  let networkEvents = 0
  let blockedEvents = 0
  for (const e of events) {
    if (e.type.startsWith('file')) fileEvents++
    else if (e.type.startsWith('network') || e.type.startsWith('http') || e.type.startsWith('ftp') || e.type.startsWith('sni') || e.type.startsWith('websocket')) networkEvents++
    if (e.action === 'blocked') blockedEvents++
  }
  return {
    totalEvents: events.length,
    fileEvents,
    networkEvents,
    registryEvents: 0,
    blockedEvents,
  }
}

export function leaseQueuedEvents(limit: number = 100): PersistedDlpEvent[] {
  const leased = leasePendingEvents(events, limit)
  if (leased.length === 0) {
    return leased
  }

  const now = new Date().toISOString()
  const leaseId = `lease-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`
  const leaseExpireAt = new Date(Date.now() + 60_000).toISOString()

  for (const event of leased) {
    updatePersistentEventState(events, event.id, {
      state: 'sending',
      firstAttemptAt: event.firstAttemptAt || now,
      lastAttemptAt: now,
      leaseId,
      leaseExpireAt,
      error: null,
    }, nextId, MAX_EVENTS)
  }

  return leased
}

export function markQueuedEventSent(
  eventId: number,
  statusCode?: number,
  remoteEventId?: string,
  ackAt?: string
): void {
  updatePersistentEventState(events, eventId, {
    state: 'sent',
    ackAt: ackAt || new Date().toISOString(),
    nextAttemptAt: null,
    leaseId: null,
    leaseExpireAt: null,
    error: null,
    lastHttpStatus: typeof statusCode === 'number' ? statusCode : null,
    lastRemoteId: remoteEventId || null,
  }, nextId, MAX_EVENTS)
}

export function markQueuedEventFailed(
  eventId: number,
  error: string,
  retryCount?: number,
  nextAttemptAt?: string,
  statusCode?: number
): void {
  const event = events.find((item) => item.id === eventId)
  const resolvedRetryCount = retryCount ?? ((event?.retryCount || 0) + 1)
  updatePersistentEventState(events, eventId, {
    state: 'failed',
    retryCount: resolvedRetryCount,
    lastAttemptAt: new Date().toISOString(),
    nextAttemptAt: nextAttemptAt || null,
    leaseId: null,
    leaseExpireAt: null,
    error,
    lastHttpStatus: typeof statusCode === 'number' ? statusCode : (event?.lastHttpStatus ?? null),
  }, nextId, MAX_EVENTS)
}

export function markQueuedEventAbandoned(eventId: number, error: string, statusCode?: number): void {
  updatePersistentEventState(events, eventId, {
    state: 'abandoned',
    lastAttemptAt: new Date().toISOString(),
    nextAttemptAt: null,
    leaseId: null,
    leaseExpireAt: null,
    error,
    lastHttpStatus: typeof statusCode === 'number' ? statusCode : null,
  }, nextId, MAX_EVENTS)
}

export function getQueuedEventById(eventId: number): PersistedDlpEvent | undefined {
  return events.find((item) => item.id === eventId)
}

export function patchQueuedEvent(
  eventId: number,
  patch: Partial<Pick<PersistedDlpEvent, 'state' | 'retryCount' | 'firstAttemptAt' | 'lastAttemptAt' | 'ackAt' | 'nextAttemptAt' | 'leaseId' | 'leaseExpireAt' | 'error' | 'lastHttpStatus' | 'lastRemoteId' | 'sinkStates'>>
): void {
  updatePersistentEventState(events, eventId, patch, nextId, MAX_EVENTS)
}

export function listQueuedEventsByState(state: 'abandoned' | 'sent' | 'failed' | 'pending' | 'sending', limit: number = 100): PersistedDlpEvent[] {
  return events
    .filter((item) => item.state === state)
    .slice()
    .reverse()
    .slice(0, Math.max(0, limit))
}

export type { PersistedDlpEvent, PersistedSinkDeliveryStatus }

export function requeueAbandonedEvents(limit: number = 100): number {
  const targets = events.filter((item) => item.state === 'abandoned').slice(0, Math.max(0, limit))
  const now = new Date().toISOString()
  for (const event of targets) {
    updatePersistentEventState(events, event.id, {
      state: 'pending',
      lastAttemptAt: now,
      nextAttemptAt: null,
      leaseId: null,
      leaseExpireAt: null,
      error: null,
    }, nextId, MAX_EVENTS)
  }
  return targets.length
}

export function getPersistentQueueStats() {
  return getPersistentEventQueueStats(events)
}
