const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { join, resolve } = require('path')

const root = resolve(__dirname, '..')
const sourcePath = resolve(root, 'src/native/src/edr/event_reader.cpp')
const headerPath = resolve(root, 'src/native/src/edr/event_reader.h')

assert(existsSync(sourcePath), 'native EDR event reader source is missing')
assert(existsSync(headerPath), 'native EDR event reader header is missing')

const source = readFileSync(sourcePath, 'utf8')
const entry = readFileSync(resolve(root, 'src/native/src/native_entry.cpp'), 'utf8')
const binding = readFileSync(resolve(root, 'src/native/binding.gyp'), 'utf8')
const loader = readFileSync(resolve(root, 'src/electron/main/modules/native_loader.ts'), 'utf8')

for (const token of [
  'PS_EDR_PROTOCOL_MAGIC',
  'PS_EDR_PROTOCOL_MAJOR',
  'PS_EDR_EVENT_HEADER_SIZE',
  'PS_EDR_MAX_PAYLOAD_SIZE',
  'PS_EDR_BATCH_MAX',
  'EDR_EVENT_BATCH_INVALID',
  'readEventBatch',
  'getQueueStats',
  'decodeEventPayload',
]) {
  assert(source.includes(token), `native EDR reader contract is missing ${token}`)
}
assert(entry.includes('InitEdrEventReaderAddon'), 'native entry does not register the EDR event reader')
assert(binding.includes('src/edr/event_reader.cpp'), 'binding.gyp does not compile the EDR event reader')
assert(loader.includes('readEventBatch'), 'NativeAddon type does not expose readEventBatch')
assert(loader.includes('getQueueStats'), 'NativeAddon type does not expose getQueueStats')
assert(loader.includes('decodeEventPayload'), 'NativeAddon type does not expose decodeEventPayload')

const candidates = [
  join(root, 'src/native/build/Release/personal_safer.node'),
  join(root, 'src/native/build/Debug/personal_safer.node'),
]
const addonPath = candidates.find(existsSync)
if (addonPath) {
  const addon = require(addonPath)
  assert.equal(typeof addon.edr?.event_reader?.readEventBatch, 'function', 'built addon is stale: readEventBatch is missing')
  assert.equal(typeof addon.edr?.event_reader?.getQueueStats, 'function', 'built addon is stale: getQueueStats is missing')
  assert.equal(typeof addon.edr?.event_reader?.decodeEventPayload, 'function', 'built addon is stale: decodeEventPayload is missing')
  const batch = addon.edr.event_reader.readEventBatch()
  assert.equal(typeof batch.available, 'boolean', 'readEventBatch omitted availability')
  assert.equal(typeof batch.errorCode, 'number', 'readEventBatch omitted errorCode')
  assert(Array.isArray(batch.events), 'readEventBatch omitted events')
  const stats = addon.edr.event_reader.getQueueStats()
  assert.equal(typeof stats.available, 'boolean', 'getQueueStats omitted availability')
  assert.equal(typeof stats.errorCode, 'number', 'getQueueStats omitted errorCode')
}

process.stdout.write(`EDR event reader contract passed${addonPath ? ' with native exports' : ''}.\n`)
