const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')
const vm = require('node:vm')
const { transformSync } = require('../src/electron/node_modules/esbuild')
const source = readFileSync(resolve(__dirname, '../src/electron/main/modules/endpoint_controls.ts'), 'utf8')
const code = transformSync(source, { loader: 'ts', format: 'cjs' }).code
function load(scope) {
  const calls = []; const timers = []; const exports = {}
  const native = { enumerateUsbStorageDevices: () => { calls.push('usb'); return [] },
    enumeratePrintJobs: () => { calls.push('print'); return [] },
    getClipboardSnapshot: () => { calls.push('clipboard'); return { available: false } } }
  const modules = {
    electron: { clipboard: {}, nativeImage: {} },
    './file_content_adjudicator': { adjudicateFile: async () => null },
    './dlp_events': { recordExternalEndpointEvent: () => {} },
    './native_loader': { getAddon: () => ({ dlp: { endpoint_control: native } }), isAddonLoaded: () => true },
    './policy_matrix': { evaluateUnifiedPolicy: () => ({ action: 'audit' }) },
    './policy_store': { getPersistedPolicy: () => { throw new Error('must use injected session policy') } },
    './process_identity': { resolveProcessIdentity: () => ({}) }, './runtime': { runtimePath: () => '' },
  }
  const compiled = { exports }
  vm.runInNewContext(code, { module: compiled, exports, require: id => modules[id] || require(id),
    setInterval: (fn, ms) => { timers.push(ms); return ms }, clearInterval: () => {}, console, Buffer })
  compiled.exports.startEndpointControls({ scope, readPolicy: () => ({ endpointControls: {
    usb: { enabled: true }, print: { enabled: true }, clipboard: { enabled: true } } }) })
  return { calls, timers }
}
const system = load('system')
assert.deepEqual(system.calls, ['usb', 'print'])
assert.deepEqual(system.timers, [3000, 1000])
const interactive = load('interactive')
assert.deepEqual(interactive.calls, ['clipboard'])
assert.deepEqual(interactive.timers, [500])
console.log('Endpoint session ownership tests passed.')
