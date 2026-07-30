const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')

const source = readFileSync(
  resolve(__dirname, '..', 'src/electron/main/modules/endpoint_controls.ts'), 'utf8')

assert.match(source, /function clipboardDirection/,
  'clipboard direction classifier is missing')
assert.match(source, /isVmwareInboundStagingFile\(fileName\) \|\| !isAbsolute\(fileName\)/,
  'VMware inbound files must accept staging paths and unresolved inbound names')
assert.match(source, /if \(!clipboardBaselineEstablished\)[\s\S]*lastClipboardSequence = snapshot\.sequence[\s\S]*return/,
  'the first clipboard snapshot must only establish a startup baseline')
assert.match(source, /config\.inspectFiles && !inbound/,
  'inbound VMware files must not enter outbound content inspection')
assert.match(source, /channel: 'clipboard', direction, identity/,
  'the detected direction must reach unified policy evaluation')
assert.match(source, /direction=\$\{direction\}/,
  'clipboard audit must record the detected direction')

const main = readFileSync(resolve(__dirname, '..', 'src/electron/main/index.ts'), 'utf8')
const windowIndex = main.indexOf('const mainWindow = createMainWindow()')
const endpointIndex = main.indexOf('startEndpointControls()', windowIndex)
const loadedIndex = main.indexOf("webContents.once('did-finish-load'", windowIndex)
assert.ok(windowIndex >= 0 && loadedIndex > windowIndex && endpointIndex > loadedIndex,
  'endpoint controls must start only after the main window has rendered')

console.log('clipboard direction tests passed')
