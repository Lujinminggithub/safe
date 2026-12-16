import { clipboard, nativeImage } from 'electron'
import { existsSync } from 'node:fs'
import { mkdir, unlink, writeFile } from 'node:fs/promises'
import { isAbsolute, join } from 'node:path'
import { adjudicateFile } from './file_content_adjudicator'
import { recordExternalEndpointEvent } from './dlp_events'
import { getAddon, isAddonLoaded } from './native_loader'
import { evaluateUnifiedPolicy } from './policy_matrix'
import { getPersistedPolicy } from './policy_store'
import { resolveProcessIdentity, type ProcessIdentity } from './process_identity'
import { runtimePath } from './runtime'

let usbTimer: ReturnType<typeof setInterval> | null = null
let printTimer: ReturnType<typeof setInterval> | null = null
let clipboardTimer: ReturnType<typeof setInterval> | null = null
let clipboardBusy = false
let clipboardBaselineEstablished = false
let printBusy = false
let lastClipboardSequence = 0
const seenUsb = new Map<string, string>()
const seenPrintJobs = new Set<string>()
interface EndpointControlOptions {
  scope: 'system' | 'interactive'
  readPolicy?: () => any
  recordEvent?: (event: { type: string; action: 'logged' | 'blocked'; details: string; processId: number; processName: string }) => void
}
let endpointOptions: EndpointControlOptions = { scope: 'system' }
const endpointPolicy = () => (endpointOptions.readPolicy || getPersistedPolicy)()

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

function screenshotOcrVariants(image: Electron.NativeImage): Buffer[] {
  const { width, height } = image.getSize()
  if (width < 1 || height < 1) return []
  const bandHeight = Math.min(48, height)
  const preferredStep = 32
  const lastStart = Math.max(0, height - bandHeight)
  const positions: number[] = []
  for (let y = 0; y <= lastStart && positions.length < 47; y += preferredStep) positions.push(y)
  if (positions.at(-1) !== lastStart) positions.push(lastStart)
  const scale = 3
  const variants: Buffer[] = []
  let totalBytes = 0
  for (const y of positions) {
    const currentHeight = Math.min(bandHeight, height - y)
    const source = image.crop({ x: 0, y, width, height: currentHeight }).toBitmap()
    const scaledWidth = width * scale
    const scaledHeight = currentHeight * scale
    const bitmap = Buffer.allocUnsafe(scaledWidth * scaledHeight * 4)
    const row = Buffer.allocUnsafe(scaledWidth * 4)
    for (let sourceY = 0; sourceY < currentHeight; sourceY++) {
      const sourceRow = sourceY * width * 4
      for (let sourceX = 0; sourceX < width; sourceX++) {
        const pixel = source.readUInt32LE(sourceRow + sourceX * 4)
        const targetX = sourceX * scale * 4
        for (let repeatX = 0; repeatX < scale; repeatX++) {
          row.writeUInt32LE(pixel, targetX + repeatX * 4)
        }
      }
      for (let repeatY = 0; repeatY < scale; repeatY++) {
        row.copy(bitmap, (sourceY * scale + repeatY) * scaledWidth * 4)
      }
    }
    const variant = nativeImage.createFromBitmap(bitmap, {
      width: scaledWidth, height: scaledHeight,
    }).toPNG()
    if (variant.length === 0 || totalBytes + variant.length > 16 * 1024 * 1024) break
    variants.push(Buffer.from(variant))
    totalBytes += variant.length
  }
  return variants
}

function audit(type: string, action: 'logged' | 'blocked', details: string, identity?: ProcessIdentity): void {
  ;(endpointOptions.recordEvent || recordExternalEndpointEvent)({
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
  const native = endpointAddon()
  const policy = endpointPolicy()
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
  const policy = endpointPolicy()
  const config = policy.endpointControls?.clipboard
  const screenshotConfig = policy.endpointControls?.screenshot
  if (!native || (!config?.enabled && !screenshotConfig?.enabled)) {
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
    let screenshotContentHandled = false
    if (screenshotConfig?.enabled && snapshot.hasImage) {
      const image = clipboard.readImage()
      const png = image.isEmpty() ? Buffer.alloc(0) : image.toPNG()
      if (png.length > 0) {
        const directory = join(runtimePath('temp'), 'PersonalSafer', 'screenshot-inspection')
        const fileName = join(directory, `capture-${process.pid}-${snapshot.sequence}.png`)
        await mkdir(directory, { recursive: true })
        await writeFile(fileName, png)
        try {
          const foregroundPid = Number(native.getForegroundProcessId?.()) || snapshot.ownerProcessId || 0
          const screenshotIdentity = foregroundPid === snapshot.ownerProcessId && identity
            ? identity : resolveProcessIdentity(foregroundPid, identity?.processName || '')
          const verdict = await adjudicateFile(fileName, 'screenshot', {
            processId: foregroundPid,
            processName: screenshotIdentity?.processName,
            identity: screenshotIdentity,
            direction: 'outbound',
            forceInspection: true,
            ocrImageVariants: screenshotOcrVariants(image),
            policySnapshot: policy,
          })
          const matchCount = verdict?.evidence?.matches?.length || 0
          const sensitive = matchCount > 0 ||
            (!!verdict && ['block', 'quarantine'].includes(verdict.action))
          const decision = evaluateUnifiedPolicy(policy.unifiedRules, {
            channel: 'screenshot', direction: 'outbound', identity: screenshotIdentity,
            classification: verdict?.evidence?.classification,
          }, screenshotConfig.block && sensitive ? 'block' : 'audit')
          screenshotContentHandled = true
          const details = `sequence=${snapshot.sequence} reason=${decision.ruleId || verdict?.reason || 'content-clean'} matches=${matchCount} ocrChars=${verdict?.evidence?.metrics?.extractedTextChars || 0}`
          if (decision.action === 'block') {
            const cleared = native.clearClipboardIfCurrent(snapshot.sequence)
            audit('screenshot_content', cleared ? 'blocked' : 'logged', `${details} cleared=${cleared}`, screenshotIdentity)
            if (cleared) return
          } else {
            audit('screenshot_content', 'logged', details, screenshotIdentity)
          }
        } finally {
          await unlink(fileName).catch(() => {})
        }
      }
    }
    // One clipboard sequence must have one image verdict. A clean screenshot must
    // not fall through and be blocked again by the generic blockImages switch.
    if (screenshotContentHandled) return
    if (!config?.enabled) return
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
          policySnapshot: policy,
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
  const policy = endpointPolicy()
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

export function startEndpointControls(options: EndpointControlOptions = { scope: 'system' }): void {
  if (usbTimer || clipboardTimer || printTimer) return
  endpointOptions = options
  const onError = () => { try { audit('endpoint_error', 'logged', 'ENDPOINT_POLL_FAILED') } catch {} }
  if (options.scope === 'system') {
    pollUsb()
    void pollPrintJobs().catch(onError)
    usbTimer = setInterval(() => { try { pollUsb() } catch { onError() } }, 3_000)
    printTimer = setInterval(() => { void pollPrintJobs().catch(onError) }, 1_000)
  } else {
    void pollClipboard().catch(onError)
    clipboardTimer = setInterval(() => { void pollClipboard().catch(onError) }, 500)
  }
}

export function stopEndpointControls(): void {
  if (usbTimer) clearInterval(usbTimer)
  if (clipboardTimer) clearInterval(clipboardTimer)
  if (printTimer) clearInterval(printTimer)
  usbTimer = clipboardTimer = printTimer = null
  clipboardBaselineEstablished = false
  lastClipboardSequence = 0
}

export function getEndpointControlStatus(): Record<string, unknown> {
  const native = endpointAddon()
  let devices: any[] = []
  try { devices = native?.enumerateUsbStorageDevices() || [] } catch {}
  return {
    running: !!(usbTimer || clipboardTimer || printTimer),
    nativeAvailable: !!native,
    usbDevices: devices,
    screenshotAccelerators: [],
    screenshotContentMonitoring: endpointPolicy().endpointControls?.screenshot?.enabled === true,
    lastClipboardSequence,
  }
}
