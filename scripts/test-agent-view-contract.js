const { strict: assert } = require('node:assert')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const moduleRoot = join(electronRoot, 'main', 'modules')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')

function compile(outputRoot) {
  const sources = ['agent_view.ts', 'edr_types.ts', 'broker_protocol.ts']
    .map((name) => join(moduleRoot, name))
  const result = spawnSync(process.execPath, [compiler,
    '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--outDir', outputRoot, ...sources,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) {
    throw new Error(`agent view contract compilation failed:\n${result.stdout}${result.stderr}`)
  }
}

function finding(overrides = {}) {
  return {
    id: 'finding-1',
    schemaVersion: 1,
    ruleId: 'credential-theft-secret-rule',
    ruleName: 'ATT&CK T1003 policy generation 77',
    severity: 'high',
    mode: 'block',
    response: 'block_operation',
    timestampMs: Date.parse('2026-08-07T10:00:00.000Z'),
    processKey: 'powershell.exe:123:456',
    pid: 123,
    processName: 'powershell.exe\r\nspoofed',
    target: 'C:\\Users\\Public\\document.docx\u0000ignored',
    summary: 'ruleId=secret evidence=private ATT&CK T1003 policyGeneration=77',
    evidence: {
      ruleId: 'must-not-leak',
      rawJson: '{"token":"private"}',
      technique: 'ATT&CK T1003',
      sensorCapabilities: ['kernel-secret'],
    },
    policyGeneration: 77,
    ...overrides,
  }
}

function assertExactKeys(value, expected, label) {
  assert.deepEqual(Object.keys(value).sort(), [...expected].sort(), `${label} keys changed`)
}

function main() {
  const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-agent-view-'))
  try {
    compile(outputRoot)
    const view = require(join(outputRoot, 'agent_view.js'))

    const original = finding()
    const snapshot = structuredClone(original)
    const event = view.mapFindingToUserEvent(original)
    assertExactKeys(event,
      ['id', 'timestamp', 'severity', 'title', 'application', 'target', 'outcome'],
      'user event')
    assert.deepEqual(original, snapshot, 'finding input was modified')
    assert.equal(event.timestamp, '2026-08-07T10:00:00.000Z')
    assert.equal(event.severity, 'high')
    assert.equal(event.application, 'powershell.exe spoofed')
    assert.equal(event.target, 'C:\\Users\\Public\\document.docx ignored')
    assert.equal(event.outcome, 'blocked')
    assert.match(event.id, /^event-[a-f0-9]{24}$/)

    const serialized = JSON.stringify(event)
    for (const secret of [
      'credential-theft-secret-rule', 'ATT&CK', 'T1003', 'policy generation',
      'policyGeneration', 'ruleId', 'evidence', 'must-not-leak', 'kernel-secret', 'private',
    ]) {
      assert(!serialized.toLowerCase().includes(secret.toLowerCase()), `event leaked ${secret}: ${serialized}`)
    }

    assert.equal(view.mapFindingToUserEvent(finding({ severity: 'critical', response: 'quarantine', mode: 'audit' })).severity,
      'critical')
    assert.equal(view.mapFindingToUserEvent(finding({ severity: 'medium', response: 'alert', mode: 'audit' })).severity,
      'warning')
    assert.equal(view.mapFindingToUserEvent(finding({ severity: 'low', response: 'observe', mode: 'audit' })).severity,
      'warning')
    assert.equal(view.mapFindingToUserEvent(finding({ severity: 'info', response: 'observe', mode: 'audit' })).severity,
      'info')
    assert.equal(view.mapFindingToUserEvent(finding({ response: 'quarantine', mode: 'audit' })).outcome, 'contained')
    assert.equal(view.mapFindingToUserEvent(finding({ response: 'isolate_network', mode: 'audit' })).outcome, 'contained')
    assert.equal(view.mapFindingToUserEvent(finding({ response: 'alert', mode: 'audit' })).outcome, 'observed')
    const defaults = view.mapFindingToUserEvent(finding({ processName: '', target: '', timestampMs: NaN }))
    assert.equal(defaults.application, 'Unknown application')
    assert.equal(defaults.target, 'This device')
    assert.equal(defaults.timestamp, '1970-01-01T00:00:00.000Z')
    assert.equal(view.mapFindingToUserEvent(finding({ timestampMs: Number.MAX_VALUE })).timestamp,
      '1970-01-01T00:00:00.000Z')

    const baseSummary = {
      serviceRunning: true,
      driverHealthy: true,
      protectionReadable: true,
      protectionEnabled: true,
      maintenanceActive: false,
      managementError: false,
      edrRuntimeAvailable: true,
      capabilityStates: ['active'],
      ruleHealthStates: ['active'],
      highRiskFindingCount: 0,
      managementConfigured: true,
      managementConnected: true,
      lastSyncAt: '2026-08-07T09:00:00.000Z',
      deviceName: 'WORKSTATION-1',
      version: '1.0.0.1',
      eventCount: 4,
    }
    const expectedStates = [
      ['protected', {}],
      ['protected_offline', { managementConnected: false }],
      ['attention', { highRiskFindingCount: 1 }],
      ['repair_required', { driverHealthy: false }],
      ['maintenance', { maintenanceActive: true }],
    ]
    for (const [state, changes] of expectedStates) {
      const input = { ...baseSummary, ...changes }
      const before = structuredClone(input)
      const summary = view.createAgentSummary(input)
      assert.equal(summary.state, state)
      assertExactKeys(summary,
        ['state', 'message', 'managementConnected', 'lastSyncAt', 'deviceName', 'version', 'eventCount'],
        `summary ${state}`)
      assert.deepEqual(input, before, `summary ${state} modified its input`)
    }
    assert.equal(view.createAgentSummary({
      ...baseSummary,
      managementConfigured: false,
      managementConnected: false,
    }).state, 'protected')

    const postureCases = [
      ['normal online', {}, 'protected'],
      ['management offline only', { managementConnected: false }, 'protected_offline'],
      ['policy source error', { managementError: true }, 'attention'],
      ['protection disabled', { protectionEnabled: false }, 'repair_required'],
      ['protection unreadable', { protectionReadable: false }, 'repair_required'],
      ['EDR runtime unavailable', { edrRuntimeAvailable: false }, 'repair_required'],
      ['runtime sensor degraded', { capabilityStates: ['active', 'degraded'] }, 'attention'],
      ['rule health degraded', { ruleHealthStates: ['active', 'degraded'] }, 'attention'],
      ['expected unsupported sensor', { capabilityStates: ['active', 'unsupported'] }, 'protected'],
      ['disabled rule', { ruleHealthStates: ['active', 'disabled'] }, 'protected'],
      ['service stopped', { serviceRunning: false }, 'repair_required'],
      ['driver failed', { driverHealthy: false }, 'repair_required'],
      ['high-risk finding', { highRiskFindingCount: 2 }, 'attention'],
      ['attention outranks offline', { managementConnected: false, managementError: true }, 'attention'],
      ['repair outranks attention', { driverHealthy: false, highRiskFindingCount: 2 }, 'repair_required'],
      ['maintenance outranks repair', {
        maintenanceActive: true,
        serviceRunning: false,
        driverHealthy: false,
        protectionReadable: false,
        protectionEnabled: false,
        managementError: true,
      }, 'maintenance'],
    ]
    for (const [label, changes, expectedState] of postureCases) {
      assert.equal(view.evaluateAgentUserState({ ...baseSummary, ...changes }), expectedState, label)
    }

    assert.equal(view.parseAgentEventsLimit(undefined), 50)
    assert.equal(view.parseAgentEventsLimit({}), 50)
    assert.equal(view.parseAgentEventsLimit({ limit: 1 }), 1)
    assert.equal(view.parseAgentEventsLimit({ limit: 200 }), 200)
    for (const params of [{ limit: 0 }, { limit: 201 }, { limit: 1.5 }, { limit: '5' },
      { limit: 5, extra: true }, null, []]) {
      assert.throws(() => view.parseAgentEventsLimit(params), /AGENT_EVENTS_PARAMS_INVALID/)
    }
    const throwingLimit = {}
    Object.defineProperty(throwingLimit, 'limit', { enumerable: true, get() { throw new Error('private') } })
    assert.throws(() => view.parseAgentEventsLimit(throwingLimit), /AGENT_EVENTS_PARAMS_INVALID/)
    assert.doesNotThrow(() => view.assertAgentSummaryParams(undefined))
    assert.doesNotThrow(() => view.assertAgentSummaryParams({}))
    for (const params of [{ extra: true }, null, [], { limit: 5 }]) {
      assert.throws(() => view.assertAgentSummaryParams(params), /AGENT_SUMMARY_PARAMS_INVALID/)
    }

    const brokerProtocolSource = readFileSync(join(moduleRoot, 'broker_protocol.ts'), 'utf8')
    const systemBrokerSource = readFileSync(join(moduleRoot, 'system_broker.ts'), 'utf8')
    for (const method of ['agent.summary', 'agent.events']) {
      assert(brokerProtocolSource.includes(`'${method}'`), `${method} missing from BrokerMethod`)
      assert(systemBrokerSource.includes(`case '${method}'`), `${method} missing from system broker dispatch`)
    }

    process.stdout.write('Agent view contract passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
