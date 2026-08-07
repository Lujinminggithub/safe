const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const appPath = resolve(root, 'src/electron/renderer/src/App.vue')
const dialogPath = resolve(root, 'src/electron/renderer/src/components/common/AppErrorDialog.vue')
const alertUtilityPath = resolve(root, 'src/electron/renderer/src/utils/user_alert.ts')
const componentPaths = {
  overview: resolve(root, 'src/electron/renderer/src/components/agent/SecurityOverview.vue'),
  events: resolve(root, 'src/electron/renderer/src/components/agent/RiskEvents.vue'),
  device: resolve(root, 'src/electron/renderer/src/components/agent/DeviceStatus.vue'),
}
const storePath = resolve(root, 'src/electron/renderer/src/stores/agent.ts')
const preloadPath = resolve(root, 'src/electron/preload/index.ts')
const typesPath = resolve(root, 'src/electron/renderer/src/types/global.d.ts')
const productHandlersPath = resolve(root, 'src/electron/main/ipc/product_handler_registry.ts')
const mainPath = resolve(root, 'src/electron/main/index.ts')

function main() {
  for (const [name, path] of Object.entries(componentPaths)) {
    assert(existsSync(path), `agent ${name} component is missing`)
  }
  assert(existsSync(storePath), 'agent renderer store is missing')
  assert(existsSync(alertUtilityPath), 'user alert sanitizer utility is missing')
  const app = readFileSync(appPath, 'utf8')
  const dialog = readFileSync(dialogPath, 'utf8')
  assert(dialog.includes('title="关闭" aria-label="关闭"'), 'the themed alert dialog close label is not user-readable Chinese')
  assert(dialog.includes('>确定</button>'), 'the themed alert dialog confirmation label is not user-readable Chinese')
  for (const component of ['SecurityOverview', 'RiskEvents', 'DeviceStatus']) {
    assert(app.includes(component), `App.vue does not mount ${component}`)
  }
  assert(app.includes("'overview' | 'events' | 'device'"), 'App.vue does not restrict product tabs to the three user views')
  for (const tab of ["activeTab === 'overview'", "activeTab === 'events'", "activeTab === 'device'"]) {
    assert(app.includes(tab), `App.vue is missing product tab: ${tab}`)
  }
  for (const hidden of [
    'EdrStatus', 'DlpStatus', 'SystemDashboard', 'AuditLog', 'useEdrStore', 'useDlpStore',
    'useAuditStore', 'useMonitorStore', "activeTab === 'dlp'", "activeTab === 'audit'",
    "activeTab === 'edr'", "activeTab === 'monitor'",
  ]) {
    assert(!app.includes(hidden), `legacy professional UI remains in App.vue: ${hidden}`)
  }
  for (const professionalTerm of [
    'EDR', 'DLP', 'policy generation', 'sensor capabilities', 'ruleId', 'ATT&CK',
    'System health', 'Endpoint security', '审计配置', '代理配置',
  ]) {
    assert(!app.toLowerCase().includes(professionalTerm.toLowerCase()), `professional term remains in App.vue: ${professionalTerm}`)
  }
  assert(app.includes("from '@/utils/user_alert'"), 'App does not import the tested user alert utility')
  assert(app.includes('buildUserAlert(alert)'), 'App does not use the tested user alert utility')
  assert(!app.includes('sanitizeUserText'), 'App retains an untested inline alert sanitizer')
  const alertUtility = readFileSync(alertUtilityPath, 'utf8')
  assert(alertUtility.includes("from '../../../shared/user_visible_text'"),
    'renderer alert sanitizer does not use the shared user-visible text boundary')
  assert(!alertUtility.includes('const INTERNAL_CAPABILITY_IDS'), 'alert sanitizer duplicates capability IDs')

  const store = readFileSync(storePath, 'utf8')
  assert(store.includes("defineStore('agent'"), 'agent store is not defined')
  assert(store.includes('window.saferAPI.agent.getSummary()'), 'agent store does not read the summary')
  assert(store.includes('window.saferAPI.agent.getEvents(50)'), 'agent store does not read the bounded event list')
  assert(store.includes('if (loading.value)'), 'agent refresh lacks re-entry protection')
  assert(store.includes('Promise.allSettled'), 'agent summary and events are not settled independently')
  assert(store.includes('summaryError'), 'agent store does not expose summary-specific failure state')
  assert(store.includes('eventsError'), 'agent store does not expose event-specific failure state')
  for (const forbiddenApi of ['.edr.', '.dlp.', '.monitor.', '.audit.', '.proxy.', '.security.', '.app.']) {
    assert(!store.includes(forbiddenApi), `agent store accesses a forbidden API: ${forbiddenApi}`)
  }
  assert(!store.includes('error.message'), 'agent store leaks a low-level error message')

  const components = Object.fromEntries(Object.entries(componentPaths).map(([name, path]) => [name, readFileSync(path, 'utf8')]))
  for (const [name, source] of Object.entries(components)) {
    assert(source.includes("@/stores/agent") || source.includes('defineProps'), `${name} bypasses the agent view model`)
    assert(!source.includes('window.saferAPI'), `${name} calls IPC directly`)
  }
  for (const label of ['安全概览', '最近事件', '最近同步']) {
    assert(components.overview.includes(label), `overview is missing user label: ${label}`)
  }
  for (const stateLabel of ['已保护', '离线保护', '需要关注', '需要修复', '维护中']) {
    assert(components.overview.includes(stateLabel), `overview is missing state mapping: ${stateLabel}`)
  }
  assert(!/\{\{\s*(?:agentStore\.)?summary\??\.state\s*\}\}/u.test(components.overview), 'overview renders the internal state enum')
  for (const label of ['时间', '级别', '应用', '目标', '结果']) {
    assert(components.events.includes(label), `events table is missing column: ${label}`)
  }
  for (const label of ['提示', '警告', '高风险', '严重', '已记录', '已阻止', '已隔离', '未完成']) {
    assert(components.events.includes(label), `events view is missing enum mapping: ${label}`)
  }
  assert(!/\{\{\s*event\.(?:severity|outcome)\s*\}\}/u.test(components.events), 'events renders an internal enum')
  const eventTableStart = components.events.indexOf('<table')
  const eventTableEnd = components.events.indexOf('</table>', eventTableStart)
  assert(eventTableStart >= 0 && eventTableEnd > eventTableStart, 'events view is missing the event table')
  const eventTable = components.events.slice(eventTableStart, eventTableEnd)
  assert(components.events.includes('class="event-state state-message"'), 'empty and loading events lack a viewport-sized state region')
  assert(!eventTable.includes('state-message'), 'empty or loading events remain inside the horizontally scrolling table')
  assert(!eventTable.includes('agentStore.loading'), 'event loading state remains coupled to the wide table')
  assert(!eventTable.includes('events.length === 0'), 'event empty state remains coupled to the wide table')
  assert(components.events.includes('v-if="agentStore.eventsError"'), 'events view lacks a dedicated event error')
  assert(components.events.includes('v-if="agentStore.events.length === 0"'),
    'event error replaces the retained event snapshot instead of displaying independently')
  for (const label of ['设备名称', '客户端版本', '管理连接', '最近同步', '已连接', '离线']) {
    assert(components.device.includes(label), `device view is missing user label: ${label}`)
  }
  assert(components.device.includes('无法确认'), 'device view presents a failed summary read as offline')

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
  assert(!store.includes('setRuleMode'), 'renderer store can mutate signed policy')
  for (const source of Object.values(components)) assert(!source.includes('<select'), 'a product view exposes policy editing')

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
