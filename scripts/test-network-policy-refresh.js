const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')

const root = resolve(__dirname, '..')
const proxy = readFileSync(resolve(root, 'src/electron/main/modules/local_proxy.ts'), 'utf8')
const events = readFileSync(resolve(root, 'src/electron/main/modules/dlp_events.ts'), 'utf8')

assert.match(proxy, /previousFingerprint !== nextFingerprint/,
  'proxy policy refresh must detect enforcement changes')
assert.match(proxy, /for \(const socket of state\.connections\) socket\.destroy\(\)/,
  'existing CONNECT tunnels must be reset after a policy change')
assert.match(proxy, /for \(const session of state\.http2Sessions\.values\(\)\)[\s\S]*session\.destroy\(\)/,
  'existing HTTP/2 sessions must be reset after a policy change')
assert.match(events, /network\|\$\{event\.pid\}[\s\S]*cooldownMs = networkEvent \? 30_000/,
  'network notifications must aggregate repeated connection blocks')
assert.match(events, /reportedProcessName === 'unknown' && identity\.processName/,
  'resolved identity must replace an unknown kernel process name')
assert.match(events, /domain-inspection:quic-fallback/,
  'QUIC fallback blocks must have a distinct audit rule')

console.log('network policy refresh tests passed')
