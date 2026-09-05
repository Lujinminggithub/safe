const { strict: assert } = require('node:assert')
const { existsSync, readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const renderer = join(root, 'src', 'electron', 'renderer', 'src')
const appPath = join(renderer, 'App.vue')
const components = [
  join(renderer, 'components', 'home', 'SecurityHome.vue'),
  join(renderer, 'components', 'home', 'LiquidScanOrb.vue'),
  join(renderer, 'components', 'device', 'ComputerInfo.vue'),
  join(renderer, 'components', 'tools', 'SecurityTools.vue'),
  join(renderer, 'components', 'agent', 'RiskEvents.vue'),
]
for (const path of components) assert(existsSync(path), `product component is missing: ${path}`)

const app = readFileSync(appPath, 'utf8')
for (const label of ['安全首页', '病毒扫描', '计算机信息', '安全工具', '风险记录']) {
  assert(app.includes(label), `client navigation is missing ${label}`)
}
for (const hidden of [
  'DlpStatus', 'EdrStatus', 'SystemDashboard', 'AuditLog', 'useDlpStore', 'useEdrStore',
  '策略配置', 'policy JSON', 'ATT&CK', 'ruleId',
]) assert(!app.includes(hidden), `professional UI remains exposed: ${hidden}`)

const preload = readFileSync(join(root, 'src', 'electron', 'preload', 'index.ts'), 'utf8')
const types = readFileSync(join(renderer, 'types', 'global.d.ts'), 'utf8')
const handlers = readFileSync(join(root, 'src', 'electron', 'main', 'ipc', 'product_handler_registry.ts'), 'utf8')
const topLevels = [...preload.matchAll(/^  ([a-zA-Z][a-zA-Z0-9]*): \{/gm)].map((match) => match[1])
assert.deepEqual(topLevels, ['agent', 'security', 'app'], 'preload exposes non-product namespaces')
for (const forbidden of ['getPolicy', 'setPolicy', 'driver', 'protection.unlock', 'certificate', 'arbitrary']) {
  assert(!preload.toLocaleLowerCase('en-US').includes(forbidden.toLocaleLowerCase('en-US')),
    `preload exposes privileged operation ${forbidden}`)
  assert(!types.toLocaleLowerCase('en-US').includes(forbidden.toLocaleLowerCase('en-US')),
    `renderer type exposes privileged operation ${forbidden}`)
}
for (const channel of [
  'agent:get-summary', 'agent:get-events', 'agent:get-computer-info', 'agent:get-scans',
  'agent:start-scan', 'agent:pause-scan', 'agent:resume-scan', 'agent:cancel-scan',
]) assert(handlers.includes(channel), `product handler is missing ${channel}`)
assert(handlers.includes("type !== 'quick' && type !== 'full'"), 'Renderer can start an unbounded custom scan')
assert(handlers.includes('AGENT_SCAN_ID_INVALID'), 'scan control does not validate task identity')

const main = readFileSync(join(root, 'src', 'electron', 'main', 'index.ts'), 'utf8')
assert(main.includes("from './ipc/product_handler_registry'"), 'interactive main does not use product handlers')
assert(!main.includes("from './ipc/handler_registry'"), 'interactive main still registers professional handlers')
assert(main.includes('requestSingleInstanceLock'), 'interactive client is not single-instance')

const tray = readFileSync(join(root, 'src', 'electron', 'main', 'tray.ts'), 'utf8')
for (const hidden of ['DLP 状态', '审计日志', '系统监控']) {
  assert(!tray.includes(hidden), `tray exposes professional menu item ${hidden}`)
}
process.stdout.write('EDR UI mode contract passed.\n')
