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
  const { EDR_CAPABILITY_IDS } = require(compiledModule('shared/edr_capabilities.ts'))
  const bridgeSource = readFileSync(join(electronRoot, 'main', 'modules', 'security_alert_bridge.ts'), 'utf8')
  assert(bridgeSource.includes("from '../../shared/user_visible_text'"),
    'main alert bridge does not use the shared user-visible text boundary')
  assert(!bridgeSource.includes('INTERNAL_CONTENT'), 'main alert bridge retains a drifting private sanitizer')
  const productMain = readFileSync(join(electronRoot, 'main', 'index.ts'), 'utf8')
  assert(productMain.includes("from './modules/security_alert_bridge'"), 'product main does not import the alert bridge')
  assert(productMain.includes("requestBroker('agent.events', { limit: 200 })"),
    'product main does not feed alerts from the read-only agent event path')
  assert(productMain.includes("window.webContents.send(channel, alert)"),
    'product main has no security alert producer')
  let current = [event('history', { outcome: 'blocked' })]
  let scans = [{ taskId: 'scan-history', state: 'completed', findings: 2, quarantinedCount: 2,
    quarantineFailedCount: 0 }]
  let fail = false
  let available = true
  let timerCallback = null
  let clearedTimer = null
  const alerts = []
  const notices = []
  let nowMs = Date.parse('2026-08-07T10:00:00.000Z')
  const bridge = new SecurityAlertBridge({
    requestEvents: async () => {
      if (fail) throw new Error('private broker path')
      return current
    },
    requestScans: async () => scans,
    showNotice: (notice) => notices.push(notice),
    getTarget: () => available ? { send: (channel, payload) => alerts.push([channel, payload]) } : null,
    setInterval: (callback) => { timerCallback = callback; return 17 },
    clearInterval: (timer) => { clearedTimer = timer },
    intervalMs: 1000,
    now: () => nowMs,
  })

  bridge.start()
  await bridge.pollNow()
  assert.equal(alerts.length, 0, 'startup baseline replayed historical alerts')
  assert.equal(notices.length, 0, 'startup baseline replayed historical scan notices')
  assert.equal(typeof timerCallback, 'function')

  scans = [...scans, { taskId: 'scan-new', state: 'scanning', findings: 1, quarantinedCount: 0,
    quarantineFailedCount: 0 }]
  await bridge.pollNow()
  assert.equal(notices.length, 0, 'running scan emitted a completion notice')
  scans = scans.map((scan) => scan.taskId === 'scan-new'
    ? { ...scan, state: 'completed', findings: 3, quarantinedCount: 2, quarantineFailedCount: 1 }
    : scan)
  await bridge.pollNow()
  assert.equal(notices.length, 1, 'completed scan did not emit exactly one aggregate notice')
  assert(notices[0].message.includes('3') && notices[0].message.includes('2') && notices[0].message.includes('1'))
  await bridge.pollNow()
  assert.equal(notices.length, 1, 'completed scan notice was repeated')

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

  current = [...current, event('same-block-new-id', { outcome: 'blocked' })]
  await bridge.pollNow()
  assert.equal(alerts.length, 1, 'same blocked action with a new finding id bypassed semantic cooldown')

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

  const boundaryCases = [
    ['process_snapshot', 'normal-target'],
    ['ATTCK T1055', 'normal-target'],
    ['ATT&CK T1003', 'normal-target'],
    ['rule\u200bId=private', 'normal-target'],
    ['EDR-CRED-001', 'normal-target'],
    ['normal.exe', '前缀 {"token":"private"} 后缀'],
    ['normal.exe', 'policy generation 88 evidence private'],
    ...EDR_CAPABILITY_IDS.map((capabilityId) => [`状态 ${capabilityId}`, 'normal-target']),
  ]
  const boundaryStart = alerts.length
  for (const [index, [application, target]] of boundaryCases.entries()) {
    nowMs += 30_001
    current = [...current, event(`boundary-${index}`, { outcome: 'blocked', application, target })]
    await bridge.pollNow()
  }
  assert.equal(alerts.length, boundaryStart + boundaryCases.length)
  for (const [index, [application, target]] of boundaryCases.entries()) {
    const output = JSON.stringify(alerts[boundaryStart + index][1])
    for (const internal of [application, target, 'private']) {
      if (internal !== 'normal.exe' && internal !== 'normal-target') {
        assert(!output.includes(internal), `user-visible boundary leaked ${JSON.stringify(internal)}`)
      }
    }
  }

  const beforeChinese = alerts.length
  current = [...current, event('normal-chinese', {
    outcome: 'blocked', application: '企业微信.exe', target: 'C:\\用户\\公开\\报告.docx',
  })]
  await bridge.pollNow()
  assert.equal(alerts.length, beforeChinese + 1)
  assert(alerts.at(-1)[1].message.includes('企业微信.exe'), 'normal Chinese application was not preserved')
  assert(alerts.at(-1)[1].message.includes('C:\\用户\\公开\\报告.docx'), 'normal Chinese target was not preserved')

  const beforeLowObserved = alerts.length
  current = [...current, event('low-observed', { severity: 'info' })]
  await bridge.pollNow()
  assert.equal(alerts.length, beforeLowObserved, 'low observed event should not interrupt the user')

  current = [...current, event('critical-observed', { severity: 'critical' })]
  await bridge.pollNow()
  assert.equal(alerts.length, beforeLowObserved, 'critical observed event interrupted the user without a response action')

  available = false
  current = [...current, event('destroyed-window', { outcome: 'contained' })]
  await bridge.pollNow()
  assert.equal(alerts.length, beforeLowObserved, 'destroyed window still received an alert')

  fail = true
  await bridge.pollNow()
  fail = false
  available = true
  current = [...current, event('after-recovery', { outcome: 'failed' })]
  await bridge.pollNow()
  assert.equal(alerts.length, beforeLowObserved + 1, 'bridge did not recover after a broker poll failure')

  bridge.stop()
  assert.equal(clearedTimer, 17, 'stop did not clear the poll timer')
  await timerCallback()
  assert.equal(alerts.length, beforeLowObserved + 1, 'stopped bridge continued polling')

  process.stdout.write('Security alert bridge behavior passed.\n')
}

try {
  main().finally(() => rmSync(outputRoot, { recursive: true, force: true }))
} catch (error) {
  rmSync(outputRoot, { recursive: true, force: true })
  throw error
}
