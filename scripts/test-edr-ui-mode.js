const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const appPath = resolve(root, 'src/electron/renderer/src/App.vue')
const componentPath = resolve(root, 'src/electron/renderer/src/components/edr/EdrStatus.vue')
const storePath = resolve(root, 'src/electron/renderer/src/stores/edr.ts')
const preloadPath = resolve(root, 'src/electron/preload/index.ts')
const typesPath = resolve(root, 'src/electron/renderer/src/types/global.d.ts')
const productHandlersPath = resolve(root, 'src/electron/main/ipc/product_handler_registry.ts')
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
  assert(existsSync(productHandlersPath), 'product IPC handler registry is missing')
  const handlers = readFileSync(productHandlersPath, 'utf8')
  const exposedTopLevels = [...preload.matchAll(/^  ([a-zA-Z][a-zA-Z0-9]*): \{/gm)].map((match) => match[1])
  assert.deepEqual(exposedTopLevels, ['agent', 'security', 'app'], 'preload exposes non-product top-level APIs')
  for (const mapping of [
    "getSummary: () => ipcRenderer.invoke('agent:get-summary')",
    "getEvents: (limit?: number) => ipcRenderer.invoke('agent:get-events', limit)",
    "getInfo: () => ipcRenderer.invoke('app:get-info')",
    "closeWindow: () => ipcRenderer.send('app:close-window')",
  ]) assert(preload.includes(mapping), `preload mapping is missing: ${mapping}`)
  assert(preload.includes("ipcRenderer.on('security:alert', listener)"), 'unified security alert listener is missing')
  assert(preload.includes("ipcRenderer.removeListener('security:alert', listener)"), 'security alert unsubscribe is missing')

  const forbiddenApi = [
    'monitor', 'edr', 'dlp', 'proxy', 'audit', 'getPolicy', 'setPolicy', 'clearFindings',
    'driver', 'quarantine', 'response',
  ]
  for (const forbidden of forbiddenApi) {
    assert(!preload.toLowerCase().includes(forbidden.toLowerCase()), `preload exposes forbidden API: ${forbidden}`)
    assert(!types.toLowerCase().includes(forbidden.toLowerCase()), `renderer types expose forbidden API: ${forbidden}`)
  }
  assert(!/\bany\b/u.test(types), 'renderer product API types use any')
  for (const channel of ['app:get-info', 'app:close-window', 'agent:get-summary', 'agent:get-events']) {
    assert(handlers.includes(`'${channel}'`), `product IPC handler is missing ${channel}`)
  }
  for (const forbidden of ['registerHandlers', 'handler_registry', 'driver.', 'policy.', 'quarantine.', 'response.']) {
    assert(!handlers.includes(forbidden), `product registry reaches privileged handler: ${forbidden}`)
  }
  assert(!readFileSync(storePath, 'utf8').includes('setRuleMode'), 'renderer store can mutate signed policy')
  assert(!readFileSync(componentPath, 'utf8').includes('<select'), 'EDR policy table is editable')

  const main = readFileSync(mainPath, 'utf8')
  assert(main.includes("from './ipc/product_handler_registry'"), 'main does not import the product registry')
  assert(main.includes('registerProductHandlers()'), 'main does not register product handlers')
  assert(!main.includes("from './ipc/handler_registry'"), 'main still imports the legacy registry')
  assert(!main.includes('registerHandlers()'), 'main still registers legacy handlers')
  const interactiveStartup = main.slice(main.indexOf('const mainWindow = createMainWindow()'))
  for (const forbidden of ['startDeliveryWorker()', 'startEndpointControls()', 'startEventPolling()',
    'startLocalProxy(', 'updateLocalProxyPolicy(']) {
    assert(!interactiveStartup.includes(forbidden), `EDR interactive startup still enables DLP: ${forbidden}`)
  }
  process.stdout.write('EDR UI mode contract passed.\n')
}

main()
