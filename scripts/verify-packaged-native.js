const addonPath = process.argv[2]
if (!addonPath) throw new Error('Native addon path is required')

const addon = require(addonPath)
if (typeof addon?.dlp?.kernel_comm?.deliverOutboundFile !== 'function') {
  throw new Error('Packaged native addon is missing deliverOutboundFile')
}
if (typeof addon?.dlp?.kernel_comm?.normalizeFilePath !== 'function') {
  throw new Error('Packaged native addon is missing DOS path normalization')
}
if (typeof addon?.dlp?.identity_resolver?.resolveProcess !== 'function') {
  throw new Error('Packaged native addon is missing process identity resolution')
}
for (const method of [
  'enumerateUsbStorageDevices', 'setUsbDeviceEnabled', 'getClipboardSnapshot',
  'clearClipboardIfCurrent', 'enumeratePrintJobs', 'cancelPrintJob', 'getForegroundProcessId',
]) {
  if (typeof addon?.dlp?.endpoint_control?.[method] !== 'function') {
    throw new Error(`Packaged native addon is missing endpoint_control.${method}`)
  }
}

const identity = addon.dlp.identity_resolver.resolveProcess(process.pid)
if (!identity?.available || !identity.userSid || !identity.imagePath || !identity.sha256) {
  throw new Error(`Packaged process identity resolution failed: ${JSON.stringify(identity)}`)
}

console.log(`[verify-packaged-native] N-API ${process.versions.napi}, modules ${process.versions.modules}`)
console.log('[verify-packaged-native] outbound delivery export verified')
console.log(`[verify-packaged-native] identity resolver verified for ${identity.imagePath}`)
console.log('[verify-packaged-native] endpoint control exports verified')
