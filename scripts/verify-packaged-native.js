const addonPath = process.argv[2]
if (!addonPath) throw new Error('Native addon path is required')

const addon = require(addonPath)
if (typeof addon?.dlp?.kernel_comm?.deliverOutboundFile !== 'function') {
  throw new Error('Packaged native addon is missing deliverOutboundFile')
}

console.log(`[verify-packaged-native] N-API ${process.versions.napi}, modules ${process.versions.modules}`)
console.log('[verify-packaged-native] outbound delivery export verified')
