import { globalShortcut } from 'electron'
import { existsSync } from 'node:fs'
import { isAbsolute } from 'node:path'
import { adjudicateFile } from './file_content_adjudicator'
import { recordExternalEndpointEvent } from './dlp_events'
import { getAddon, isAddonLoaded } from './native_loader'
import { evaluateUnifiedPolicy } from './policy_matrix'
import { getPersistedPolicy } from './policy_store'
import { resolveProcessIdentity, type ProcessIdentity } from './process_identity'

let usbTimer: ReturnType<typeof setInterval> | null = null
let printTimer: ReturnType<typeof setInterval> | null = null
let clipboardTimer: ReturnType<typeof setInterval> | null = null
let clipboardBusy = false
let clipboardBaselineEstablished = false
let printBusy = false
let lastClipboardSequence = 0
const seenUsb = new Map<string, string>()
const seenPrintJobs = new Set<string>()
const screenshotAccelerators = ['PrintScreen', 'Alt+PrintScreen', 'Super+Shift+S']
const registeredScreenshotAccelerators: string[] = []

function endpointAddon() {
  const addon = getAddon()
  return addon && isAddonLoaded() ? addon.dlp.endpoint_control : undefined
}

function textMatches(patterns: unknown, text: string): boolean {
  const normalized = text.toLowerCase()
  return Array.isArray(patterns) && patterns.some((value) => normalized.includes(String(value).toLowerCase()))
}

function processBaseName(value: string): string {
  return value.replace(/\//g, '\\').split('\\').pop()?.toLowerCase() || ''
}

function isVmwareClipboardOwner(identity?: ProcessIdentity): boolean {
  return ['vmtoolsd.exe', 'vmwarednd.exe', 'vmwareuser.exe']
    .includes(processBaseName(identity?.processName || ''))
}

function isVmwareInboundStagingFile(fileName: string): boolean {
  const path = fileName.replace(/\//g, '\\').toLowerCase()
  return path.includes('\\appdata\\local\\temp\\vmware-') && path.includes('\\vmwarednd\\') ||
    path.includes('\\windows\\temp\\vmware') && path.includes('\\vmwarednd\\')
}

function clipboardDirection(identity: ProcessIdentity | undefined, files: string[]): 'inbound' | 'outbound' {
  if (!isVmwareClipboardOwner(identity)) return 'outbound'
  return files.length === 0 || files.every((fileName) =>
    isVmwareInboundStagingFile(fileName) || !isAbsolute(fileName)) ? 'inbound' : 'outbound'
}

function audit(type: string, action: 'logged' | 'blocked', details: string, identity?: ProcessIdentity): void {
  recordExternalEndpointEvent({
    type,
    action,
    details,
    processId: identity?.processId || 0,
    processName: identity?.processName || 'unknown',
  })
  try { getAddon()?.debugLog?.(type.replace(/_.*/, ''), `${action} ${details}`) } catch {}
}

function normalized(value: unknown): string {
  return String(value || '').trim().toLowerCase()
}

function usbAllowed(config: any, device: any): boolean {
  const instanceIds = new Set((config.allowedInstanceIds || []).map(normalized))
  const vidPids = new Set((config.allowedVidPids || []).map(normalized))
  const serials = new Set((config.allowedSerialNumbers || []).map(normalized))
  const pair = `${device.vid || ''}:${device.pid || ''}`.toLowerCase()
  return instanceIds.has(normalized(device.instanceId)) ||
    instanceIds.has(normalized(device.usbInstanceId)) ||
    vidPids.has(pair) || vidPids.has(pair.replace(':', '')) ||
    serials.has(normalized(device.serialNumber))
}

function pollUsb(): void {
  syncScreenshotControls()
  const native = endpointAddon()
  const policy = getPersistedPolicy()
  const config = policy.endpointControls?.usb
  if (!native || !config?.enabled) return
  for (const device of native.enumerateUsbStorageDevices()) {
    const key = normalized(device.instanceId)
    const fingerprint = `${device.enabled}:${device.problemCode}`
    if (seenUsb.get(key) === fingerprint) continue
    seenUsb.set(key, fingerprint)
    const fallback = config.blockUnlisted && !usbAllowed(config, device) ? 'block' : 'audit'
    const decision = evaluateUnifiedPolicy(policy.unifiedRules, { channel: 'usb', direction: 'inbound' }, fallback)
    const details = `device=${device.name || 'USB storage'} instance=${device.instanceId} usb=${device.usbInstanceId || '-'} vidpid=${device.vid || '-'}:${device.pid || '-'} serial=${device.serialNumber || '-'}`
    if (decision.action === 'block' && device.enabled) {
      const result = native.setUsbDeviceEnabled(device.instanceId, false)
      audit('usb_device', result.success ? 'blocked' : 'logged', `${details} result=${result.success ? 'disabled' : `error:${result.win32Error}`}`)
    } else {
      audit('usb_device', 'logged', `${details} result=${decision.action}`)
    }
  }
}

async function pollClipboard(): Promise<void> {
  if (clipboardBusy) return
  const native = endpointAddon()
  const policy = getPersistedPolicy()
  const config = policy.endpointControls?.clipboard
  if (!native || !config?.enabled) {
    clipboardBaselineEstablished = false
    return
  }
  clipboardBusy = true
  try {
    const snapshot = native.getClipboardSnapshot()
    if (!snapshot.available || !snapshot.sequence) return
    if (!clipboardBaselineEstablished) {
      lastClipboardSequence = snapshot.sequence
      clipboardBaselineEstablished = true
      return
    }
    if (snapshot.sequence === lastClipboardSequence) return
    lastClipboardSequence = snapshot.sequence
    const identity = snapshot.ownerProcessId ? resolveProcessIdentity(snapshot.ownerProcessId) : undefined
    const files = Array.isArray(snapshot.files) ? snapshot.files.map(String) : []
    const direction = clipboardDirection(identity, files)
    const inbound = direction === 'inbound'
    let fallback: 'audit' | 'block' = !inbound && (
      textMatches(config.blockedTextPatterns, snapshot.text || '') ||
      (config.blockImages && snapshot.hasImage) ||
      (config.blockFiles && files.length > 0)
    ) ? 'block' : 'audit'
    let reason = inbound ? 'vmware-inbound' : fallback === 'block' ? 'endpoint-pattern' : 'metadata-only'
    if (config.inspectFiles && !inbound) {
      for (const fileName of files) {
        const verdict = await adjudicateFile(fileName, 'clipboard', {
          processId: snapshot.ownerProcessId,
          processName: identity?.processName,
          identity,
          direction,
        })
        if (verdict && ['block', 'quarantine'].includes(verdict.action)) {
          fallback = 'block'
          reason = `${verdict.reason};file=${fileName}`
          break
        }
      }
    }
    const decision = evaluateUnifiedPolicy(policy.unifiedRules, {
      channel: 'clipboard', direction, identity,
    }, fallback)
    const details = `direction=${direction} formats=${(snapshot.formats || []).join(',')} textChars=${snapshot.text?.length || 0} files=${files.length} image=${!!snapshot.hasImage} reason=${decision.ruleId || reason}`
    if (decision.action === 'block') {
      const cleared = native.clearClipboardIfCurrent(snapshot.sequence)
      audit('clipboard_content', cleared ? 'blocked' : 'logged', `${details} cleared=${cleared}`, identity)
    } else audit('clipboard_content', 'logged', details, identity)
  } finally {
    clipboardBusy = false
  }
}

async function pollPrintJobs(): Promise<void> {
  if (printBusy) return
  const native = endpointAddon()
  const policy = getPersistedPolicy()
  const config = policy.endpointControls?.print
  if (!native || !config?.enabled) return
  printBusy = true
  try { for (const job of native.enumeratePrintJobs()) {
    const key = `${normalized(job.printerName)}:${job.jobId}`
    if (seenPrintJobs.has(key)) continue
    seenPrintJobs.add(key)
    const identity = {
      ...resolveProcessIdentity(0, 'print-spooler'),
      userName: String(job.userName || ''),
      processName: 'print-spooler',
    }
    let configuredBlock = textMatches(config.blockedPrinterNames, job.printerName) ||
      textMatches(config.blockedDocumentPatterns, job.document)
    let contentReason = 'content-unavailable'
    if (config.inspectDocumentFiles && typeof job.document === 'string' && existsSync(job.document)) {
      const verdict = await adjudicateFile(job.document, 'print', {
        identity, processName: 'print-spooler', direction: 'outbound',
      })
      contentReason = verdict?.reason || 'content-clean'
      if (verdict && ['block', 'quarantine'].includes(verdict.action)) configuredBlock = true
    } else if (config.blockWhenContentUnavailable) configuredBlock = true
    const decision = evaluateUnifiedPolicy(policy.unifiedRules, {
      channel: 'print', direction: 'outbound', identity,
    }, configuredBlock ? 'block' : 'audit')
    const details = `printer=${job.printerName} job=${job.jobId} user=${job.userName || '-'} document=${job.document || '-'} datatype=${job.dataType || '-'} content=${contentReason}`
    if (decision.action === 'block') {
      const cancelled = native.cancelPrintJob(job.printerName, job.jobId)
      audit('print_job', cancelled ? 'blocked' : 'logged', `${details} cancelled=${cancelled}`, identity)
    } else audit('print_job', 'logged', details, identity)
  } } finally { printBusy = false }
  if (seenPrintJobs.size > 10_000) seenPrintJobs.clear()
}

function handleScreenshotAttempt(accelerator: string): void {
  const native = endpointAddon()
  const policy = getPersistedPolicy()
  const config = policy.endpointControls?.screenshot
  if (!native || !config?.enabled) return
  const processId = native.getForegroundProcessId()
  const identity = resolveProcessIdentity(processId)
  const decision = evaluateUnifiedPolicy(policy.unifiedRules, {
    channel: 'screenshot', direction: 'outbound', identity,
  }, config.block ? 'block' : 'audit')
  audit('screenshot_attempt', decision.action === 'block' ? 'blocked' : 'logged',
    `accelerator=${accelerator} foregroundPid=${processId} rule=${decision.ruleId || 'endpoint-default'}`, identity)
}

function syncScreenshotControls(): void {
  const config = getPersistedPolicy().endpointControls?.screenshot
  const shouldRegister = config?.enabled === true && config?.block === true
  if (!shouldRegister && registeredScreenshotAccelerators.length > 0) {
    for (const accelerator of registeredScreenshotAccelerators) globalShortcut.unregister(accelerator)
    registeredScreenshotAccelerators.length = 0
    return
  }
  if (!shouldRegister || registeredScreenshotAccelerators.length > 0) return
  for (const accelerator of screenshotAccelerators) {
    try {
      if (globalShortcut.register(accelerator, () => handleScreenshotAttempt(accelerator))) {
        registeredScreenshotAccelerators.push(accelerator)
      }
    } catch {}
  }
}

export function startEndpointControls(): void {
  if (usbTimer) return
  pollUsb()
  void pollClipboard()
  void pollPrintJobs()
  usbTimer = setInterval(pollUsb, 3_000)
  clipboardTimer = setInterval(() => { void pollClipboard() }, 500)
  printTimer = setInterval(() => { void pollPrintJobs() }, 1_000)
  syncScreenshotControls()
  setTimeout(syncScreenshotControls, 0)
}

export function stopEndpointControls(): void {
  if (usbTimer) clearInterval(usbTimer)
  if (clipboardTimer) clearInterval(clipboardTimer)
  if (printTimer) clearInterval(printTimer)
  usbTimer = clipboardTimer = printTimer = null
  clipboardBaselineEstablished = false
  lastClipboardSequence = 0
  for (const accelerator of registeredScreenshotAccelerators) globalShortcut.unregister(accelerator)
  registeredScreenshotAccelerators.length = 0
}

export function getEndpointControlStatus(): Record<string, unknown> {
  const native = endpointAddon()
  let devices: any[] = []
  try { devices = native?.enumerateUsbStorageDevices() || [] } catch {}
  return {
    running: !!usbTimer,
    nativeAvailable: !!native,
    usbDevices: devices,
    screenshotAccelerators: [...registeredScreenshotAccelerators],
    lastClipboardSequence,
  }
}
