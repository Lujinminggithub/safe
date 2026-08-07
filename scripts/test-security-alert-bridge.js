const { strict: assert } = require('node:assert')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-alert-bridge-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileBridge() {
  const result = spawnSync(process.execPath, [
    compiler,
    join(electronRoot, 'main', 'modules', 'security_alert_bridge.ts'),
    '--outDir', outputRoot,
    '--module', 'commonjs',
    '--target', 'ES2022',
    '--moduleResolution', 'node',
    '--rootDir', electronRoot,
    '--esModuleInterop',
    '--skipLibCheck',
    '--strict',
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stdout || result.stderr || 'alert bridge compilation failed')
}

function event(id, overrides = {}) {
  return {
    id,
    timestamp: '2026-08-07T10:00:00.000Z',
    severity: 'warning',
    title: 'internal title',
    application: 'example.exe',
    target: 'C:\\Users\\Public\\report.docx',
    outcome: 'observed',
    ruleId: 'secret-rule',
    evidence: { token: 'private' },
    policyGeneration: 88,
    ...overrides,
  }
}

async function main() {
  compileBridge()
  const { SecurityAlertBridge } = require(compiledModule('main/modules/security_alert_bridge.ts'))
  const productMain = readFileSync(join(electronRoot, 'main', 'index.ts'), 'utf8')
  assert(productMain.includes("from './modules/security_alert_bridge'"), 'product main does not import the alert bridge')
  assert(productMain.includes("requestBroker('agent.events', { limit: 200 })"),
    'product main does not feed alerts from the read-only agent event path')
  assert(productMain.includes("mainWindow.webContents.send(channel, alert)"),
    'product main has no security alert producer')
  let current = [event('history', { outcome: 'blocked' })]
  let fail = false
  let available = true
  let timerCallback = null
  let clearedTimer = null
  const alerts = []
  const bridge = new SecurityAlertBridge({
    requestEvents: async () => {
      if (fail) throw new Error('private broker path')
      return current
    },
    getTarget: () => available ? { send: (channel, payload) => alerts.push([channel, payload]) } : null,
    setInterval: (callback) => { timerCallback = callback; return 17 },
    clearInterval: (timer) => { clearedTimer = timer },
    intervalMs: 1000,
  })

  bridge.start()
  await bridge.pollNow()
  assert.equal(alerts.length, 0, 'startup baseline replayed historical alerts')
  assert.equal(typeof timerCallback, 'function')

  current = [event('history', { outcome: 'blocked' }), event('new-blocked', { outcome: 'blocked' })]
  await bridge.pollNow()
  assert.equal(alerts.length, 1)
  assert.equal(alerts[0][0], 'security:alert')
  assert.deepEqual(Object.keys(alerts[0][1]).sort(), ['message', 'severity', 'title'])
  assert.equal(alerts[0][1].severity, 'warning')
  for (const internal of ['ruleId', 'evidence', 'secret-rule', 'private', 'policyGeneration', 'internal title']) {
    assert(!JSON.stringify(alerts[0][1]).includes(internal), `alert leaked ${internal}`)
  }

  await bridge.pollNow()
  assert.equal(alerts.length, 1, 'duplicate event emitted another alert')

  current = [...current, event('embedded-internals', {
    outcome: 'blocked',
    application: 'ruleId=secret-rule',
    target: '{"evidence":"private"}',
  })]
  await bridge.pollNow()
  assert.equal(alerts.length, 2)
  for (const internal of ['ruleId', 'evidence', 'secret-rule', 'private']) {
    assert(!JSON.stringify(alerts[1][1]).includes(internal), `embedded alert value leaked ${internal}`)
  }

  current = [...current, event('low-observed', { severity: 'info' })]
  await bridge.pollNow()
  assert.equal(alerts.length, 2, 'low observed event should not interrupt the user')

  current = [...current, event('critical-observed', { severity: 'critical' })]
  await bridge.pollNow()
  assert.equal(alerts.length, 3, 'critical observed event did not produce an alert')

  available = false
  current = [...current, event('destroyed-window', { outcome: 'contained' })]
  await bridge.pollNow()
  assert.equal(alerts.length, 3, 'destroyed window still received an alert')

  fail = true
  await bridge.pollNow()
  fail = false
  available = true
  current = [...current, event('after-recovery', { outcome: 'failed' })]
  await bridge.pollNow()
  assert.equal(alerts.length, 4, 'bridge did not recover after a broker poll failure')

  bridge.stop()
  assert.equal(clearedTimer, 17, 'stop did not clear the poll timer')
  await timerCallback()
  assert.equal(alerts.length, 4, 'stopped bridge continued polling')

  process.stdout.write('Security alert bridge behavior passed.\n')
}

try {
  main().finally(() => rmSync(outputRoot, { recursive: true, force: true }))
} catch (error) {
  rmSync(outputRoot, { recursive: true, force: true })
  throw error
}
