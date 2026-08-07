const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const appPath = resolve(root, 'src/electron/renderer/src/App.vue')
const componentPath = resolve(root, 'src/electron/renderer/src/components/edr/EdrStatus.vue')
const storePath = resolve(root, 'src/electron/renderer/src/stores/edr.ts')
const preloadPath = resolve(root, 'src/electron/preload/index.ts')
const typesPath = resolve(root, 'src/electron/renderer/src/types/global.d.ts')
const handlersPath = resolve(root, 'src/electron/main/ipc/handler_registry.ts')
const mainPath = resolve(root, 'src/electron/main/index.ts')

function main() {
  assert(existsSync(componentPath), 'EDR renderer component is missing')
  assert(existsSync(storePath), 'EDR renderer store is missing')
  const app = readFileSync(appPath, 'utf8')
  assert(app.includes('EdrStatus'), 'App.vue does not mount EDR status')
  assert(app.includes("'monitor' | 'edr'"), 'App.vue does not restrict product tabs to monitor and EDR')
  for (const hidden of ['DlpStatus', 'AuditLog', 'useDlpStore', 'useAuditStore', "activeTab === 'dlp'", "activeTab === 'audit'"]) {
    assert(!app.includes(hidden), `hidden DLP/audit UI remains in App.vue: ${hidden}`)
  }

  const preload = readFileSync(preloadPath, 'utf8')
  const types = readFileSync(typesPath, 'utf8')
  const handlers = readFileSync(handlersPath, 'utf8')
  for (const method of ['getStatus', 'getFindings', 'getPolicy']) {
    assert(preload.includes(method), `preload EDR API is missing ${method}`)
    assert(types.includes(method), `renderer EDR type is missing ${method}`)
  }
  for (const channel of ['edr:get-status', 'edr:get-findings', 'edr:get-policy']) {
    assert(handlers.includes(channel), `main IPC handler is missing ${channel}`)
  }
  assert(!preload.includes('setPolicy:'), 'preload exposes EDR policy mutation')
  const edrType = types.match(/edr:\s*\{([^}]*)\}/)?.[1] || ''
  assert(!edrType.includes('setPolicy:'), 'renderer EDR type exposes policy mutation')
  assert(!handlers.includes("'edr:set-policy'"), 'main IPC exposes EDR policy mutation')
  assert(!readFileSync(storePath, 'utf8').includes('setRuleMode'), 'renderer store can mutate signed policy')
  assert(!readFileSync(componentPath, 'utf8').includes('<select'), 'EDR policy table is editable')
  for (const hiddenApi of ['clearFindings', 'dlp: {', 'audit: {', 'proxy: {']) assert(!preload.includes(hiddenApi), `preload exposes hidden API: ${hiddenApi}`)

  const main = readFileSync(mainPath, 'utf8')
  const interactiveStartup = main.slice(main.indexOf('const mainWindow = createMainWindow()'))
  for (const forbidden of ['startDeliveryWorker()', 'startEndpointControls()', 'startEventPolling()',
    'startLocalProxy(', 'updateLocalProxyPolicy(']) {
    assert(!interactiveStartup.includes(forbidden), `EDR interactive startup still enables DLP: ${forbidden}`)
  }
  process.stdout.write('EDR UI mode contract passed.\n')
}

main()
