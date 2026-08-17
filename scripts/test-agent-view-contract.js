const { strict: assert } = require('node:assert')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const moduleRoot = join(electronRoot, 'main', 'modules')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')

function compile(outputRoot) {
  const sources = ['agent_view.ts', 'edr_types.ts', 'edr_rule_catalog.ts', 'broker_protocol.ts']
    .map((name) => join(moduleRoot, name))
  const result = spawnSync(process.execPath, [compiler,
    '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources,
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
    const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)
    const view = require(compiledModule('main/modules/agent_view.ts'))
    const { EDR_CAPABILITY_IDS } = require(compiledModule('main/modules/edr_types.ts'))
    const { EDR_RULE_CATALOG } = require(compiledModule('main/modules/edr_rule_catalog.ts'))

    assert(Array.isArray(EDR_CAPABILITY_IDS), 'shared EDR capability IDs are unavailable')
    assert(EDR_CAPABILITY_IDS.includes('registry_sensor'), 'registry_sensor missing from shared capability IDs')
    assert.equal(new Set(EDR_CAPABILITY_IDS).size, EDR_CAPABILITY_IDS.length,
      'shared EDR capability IDs contain duplicates')
    for (const capabilityId of EDR_CAPABILITY_IDS) {
      for (const [processName, target] of [
        [`${capabilityId}.exe`, 'baidu.com'],
        ['safe.exe', capabilityId],
      ]) {
        const mapped = view.mapFindingToUserEvent(finding({ processName, target }))
        assert(mapped)
        assert(!JSON.stringify(mapped).includes(capabilityId), `${capabilityId} leaked through user event`)
      }
    }
    const capabilitySet = new Set(EDR_CAPABILITY_IDS)
    for (const rule of EDR_RULE_CATALOG) {
      for (const capabilityId of rule.requiredCapabilities) {
        assert(capabilitySet.has(capabilityId), `${rule.id} requires undeclared capability ${capabilityId}`)
      }
    }
    for (const sourceName of ['edr_runtime.ts', 'system_broker.ts', 'edr_local_sensors.ts']) {
      const source = readFileSync(join(moduleRoot, sourceName), 'utf8')
      const literals = [...source.matchAll(/setCapability\(\s*'([a-z][a-z0-9_]+)'/gu)]
        .map((match) => match[1])
      for (const capabilityId of literals) {
        assert(capabilitySet.has(capabilityId), `${sourceName} sets undeclared capability ${capabilityId}`)
      }
    }

    const original = finding()
    const snapshot = structuredClone(original)
    const event = view.mapFindingToUserEvent(original)
    assert(event)
    assertExactKeys(event,
      ['id', 'timestamp', 'severity', 'title', 'application', 'target', 'outcome'],
      'user event')
    assert.deepEqual(original, snapshot, 'finding input was modified')
    assert.equal(event.timestamp, '2026-08-07T10:00:00.000Z')
    assert.equal(event.severity, 'high')
    assert.equal(event.application, 'Unknown application')
    assert.equal(event.target, 'This device')
    assert.equal(event.outcome, 'observed')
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
    assert.equal(view.mapFindingToUserEvent(finding({
      response: 'block_operation', mode: 'block', evidence: { operationBlocked: true },
    })).outcome, 'blocked')
    assert.equal(view.mapFindingToUserEvent(finding({
      response: 'quarantine', mode: 'block', evidence: { responseState: 'succeeded', responseAction: 'quarantine_file' },
    })).outcome, 'contained')
    assert.equal(view.mapFindingToUserEvent(finding({
      response: 'block_operation', mode: 'block', evidence: { responseState: 'failed', responseAction: 'terminate_process_tree' },
    })).outcome, 'failed')
    assert.equal(view.mapFindingToUserEvent(finding({ response: 'quarantine', mode: 'audit' })).outcome, 'observed')
    assert.equal(view.mapFindingToUserEvent(finding({ response: 'isolate_network', mode: 'audit' })).outcome, 'observed')
    assert.equal(view.mapFindingToUserEvent(finding({ response: 'alert', mode: 'audit' })).outcome, 'observed')
    const defaults = view.mapFindingToUserEvent(finding({ processName: '', target: '', timestampMs: NaN }))
    assert(defaults)
    assert.equal(defaults.application, 'Unknown application')
    assert.equal(defaults.target, 'This device')
    assert.equal(defaults.timestamp, '1970-01-01T00:00:00.000Z')
    assert.equal(view.mapFindingToUserEvent(finding({ timestampMs: Number.MAX_VALUE })).timestamp,
      '1970-01-01T00:00:00.000Z')

    for (const [observationType, expectedTarget] of [
      ['process_start', '进程启动行为'],
      ['handle_access', '受保护进程访问'],
      ['registry_change', '系统配置修改'],
      ['network_connect', '网络连接'],
    ]) {
      const mapped = view.mapFindingToUserEvent(finding({
        processName: '360PatchMgr.exe',
        target: '',
        evidence: { observationType, operationBlocked: true },
      }))
      assert(mapped)
      assert.equal(mapped.target, expectedTarget, `${observationType} retained the meaningless device fallback`)
    }

    const visibleTargets = [
      [finding({ processName: 'C:\\Program Files\\Example\\trusted.exe', target: 'C:\\Users\\Public\\report.docx' }),
        'trusted.exe', 'C:\\Users\\Public\\report.docx'],
      [finding({ processName: '企业微信.exe', target: '\\\\fileserver\\share\\report.docx' }),
        '企业微信.exe', '\\\\fileserver\\share\\report.docx'],
      [finding({ processName: 'browser.exe', target: 'baidu.com:443' }), 'browser.exe', 'baidu.com:443'],
    ]
    for (const [input, expectedApplication, expectedTarget] of visibleTargets) {
      const mapped = view.mapFindingToUserEvent(input)
      assert(mapped)
      assert.equal(mapped.application, expectedApplication)
      assert.equal(mapped.target, expectedTarget)
    }

    const secretApplications = [
      'safe.exe\nsecret-token',
      '{"ruleId":"secret-token"}',
      'ruleId=secret-token;application=safe.exe',
      'ATT&CK-T1003-secret-token.exe',
      'policyGeneration-secret-token.exe',
      'sensorCapabilities-secret-token.exe',
    ]
    const secretTargets = [
      '{"evidence":"secret-token"}',
      '["secret-token","T1003"]',
      'ruleId=secret-token;evidence=private',
      'ATT&CK T1003 secret-token',
      'policyGeneration:77 secret-token',
      'capabilities=kernel-secret-token',
    ]
    for (const processName of secretApplications) {
      const mapped = view.mapFindingToUserEvent(finding({ processName, target: 'baidu.com' }))
      assert(mapped)
      assert.equal(mapped.application, 'Unknown application')
      assert(!JSON.stringify(mapped).includes('secret-token'))
    }
    for (const target of secretTargets) {
      const mapped = view.mapFindingToUserEvent(finding({ processName: 'safe.exe', target }))
      assert(mapped)
      assert.equal(mapped.target, 'This device')
      assert(!JSON.stringify(mapped).includes('secret-token'))
    }

    const internalValueCases = [
      { processName: 'EDR-CRED-001.exe', target: 'baidu.com', hidden: 'EDR-CRED-001.exe' },
      { processName: 'C:\\tmp\\EDR-PROC-002.exe', target: 'baidu.com', hidden: 'EDR-PROC-002.exe' },
      { processName: 'process_handle_sensor', target: 'baidu.com', hidden: 'process_handle_sensor' },
      { processName: 'file_sensor.exe', target: 'baidu.com', hidden: 'file_sensor.exe' },
      { processName: 'safe.exe', target: 'EDR-CRED-001', hidden: 'EDR-CRED-001' },
      { processName: 'safe.exe', target: 'EDR-RANSOM-002', hidden: 'EDR-RANSOM-002' },
      { processName: 'safe.exe', target: 'process_handle_sensor', hidden: 'process_handle_sensor' },
      { processName: 'safe.exe', target: 'event_transport', hidden: 'event_transport' },
      { processName: 'safe.exe', target: 'C:\\tmp\\{"rawJson":"private"}.txt', hidden: 'rawJson' },
    ]
    for (const { processName, target, hidden } of internalValueCases) {
      const mapped = view.mapFindingToUserEvent(finding({ processName, target }))
      assert(mapped)
      const output = JSON.stringify(mapped)
      assert(!output.includes(hidden), `${hidden} leaked through user event`)
      assert(!output.includes('private'), `private JSON value leaked through user event: ${output}`)
      if (processName !== 'safe.exe') assert.equal(mapped.application, 'Unknown application')
      if (target !== 'baidu.com') assert.equal(mapped.target, 'This device')
    }
    for (const normalTarget of ['C:\\tmp\\[draft] report.docx', 'C:\\tmp\\[2026]\\report.docx']) {
      const mapped = view.mapFindingToUserEvent(finding({ processName: 'safe.exe', target: normalTarget }))
      assert(mapped)
      assert.equal(mapped.target, normalTarget)
    }

    const baseSummary = {
      serviceRunning: true,
      driverHealthy: true,
      protectionReadable: true,
      protectionEnabled: true,
      maintenanceActive: false,
      managementError: false,
      healthReadFailed: false,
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
      ['enabled unsupported rule', { ruleHealthStates: ['active', 'unsupported'] }, 'attention'],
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

    const healthyDependencies = () => ({
      readAddonLoaded: () => true,
      readConnection: () => ({ connected: true, canControl: true }),
      readProtection: () => ({ enabled: true, locked: true }),
      readPolicySourceStatus: () => ({
        enabled: true,
        running: true,
        lastSuccessAt: '2026-08-07T09:00:00.000Z',
        lastError: null,
      }),
      readEdrStatus: () => ({
        findingCount: 1,
        findingsBySeverity: { info: 0, low: 0, medium: 1, high: 0, critical: 0 },
        capabilities: [{ state: 'active' }],
        ruleHealth: [{ state: 'active' }],
      }),
      readFindings: (limit) => [finding()].slice(0, limit),
      readDeviceName: () => 'WORKSTATION-1',
      readVersion: () => '1.0.0.1',
    })
    const handlers = view.createAgentHandlers(healthyDependencies())
    const handlerSummary = handlers.summary(undefined)
    assert.equal(handlerSummary.state, 'protected')
    assertExactKeys(handlerSummary,
      ['state', 'message', 'managementConnected', 'lastSyncAt', 'deviceName', 'version', 'eventCount'],
      'handler summary')
    let observedLimit = 0
    const limitDependencies = healthyDependencies()
    limitDependencies.readFindings = (limit) => { observedLimit = limit; return [finding()] }
    const limitHandlers = view.createAgentHandlers(limitDependencies)
    assert.equal(limitHandlers.events({ limit: 17 }).length, 1)
    assert.equal(observedLimit, 17)
    assert.throws(() => limitHandlers.events({ limit: 0 }), /AGENT_EVENTS_PARAMS_INVALID/)

    const throwingReaders = ['readAddonLoaded', 'readConnection', 'readProtection',
      'readPolicySourceStatus', 'readEdrStatus']
    for (const reader of throwingReaders) {
      const dependencies = healthyDependencies()
      dependencies[reader] = () => { throw new Error(`private-${reader}`) }
      const result = view.createAgentHandlers(dependencies).summary(undefined)
      assert.equal(result.state, 'repair_required', reader)
      assert(!JSON.stringify(result).includes(`private-${reader}`), `${reader} error leaked`)
    }
    for (const [reader, value, property] of [
      ['readConnection', { connected: true, canControl: true }, 'connected'],
      ['readProtection', { enabled: true, locked: true }, 'enabled'],
      ['readPolicySourceStatus', {
        enabled: true, running: true, lastSuccessAt: '2026-08-07T09:00:00.000Z', lastError: null,
      }, 'lastError'],
      ['readEdrStatus', {
        findingCount: 0,
        findingsBySeverity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
        capabilities: [], ruleHealth: [],
      }, 'capabilities'],
    ]) {
      Object.defineProperty(value, property, { enumerable: true, get() { throw new Error(`secret-${reader}`) } })
      const dependencies = healthyDependencies()
      dependencies[reader] = () => value
      const result = view.createAgentHandlers(dependencies).summary(undefined)
      assert.equal(result.state, 'repair_required', `${reader}.${property}`)
      assert(!JSON.stringify(result).includes(`secret-${reader}`))
    }

    const failedFindingStore = healthyDependencies()
    failedFindingStore.readFindings = () => { throw new Error('private-store-path') }
    assert.throws(() => view.createAgentHandlers(failedFindingStore).events(undefined),
      (error) => error.message === 'AGENT_EVENTS_UNAVAILABLE' && !error.message.includes('private-store-path'))

    const throwingFindingArray = healthyDependencies()
    throwingFindingArray.readFindings = () => new Proxy([finding()], {
      get(target, property, receiver) {
        if (property === 'length') throw new Error('private-array-state')
        return Reflect.get(target, property, receiver)
      },
    })
    assert.throws(() => view.createAgentHandlers(throwingFindingArray).events(undefined),
      (error) => error.message === 'AGENT_EVENTS_UNAVAILABLE' && !error.message.includes('private-array-state'))

    const throwingCapabilityArray = healthyDependencies()
    throwingCapabilityArray.readEdrStatus = () => ({
      findingCount: 0,
      findingsBySeverity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
      capabilities: new Proxy([], {
        get(target, property, receiver) {
          if (property === Symbol.iterator) throw new Error('private-capability-state')
          return Reflect.get(target, property, receiver)
        },
      }),
      ruleHealth: [],
    })
    const throwingCapabilitySummary = view.createAgentHandlers(throwingCapabilityArray).summary(undefined)
    assert.equal(throwingCapabilitySummary.state, 'repair_required')
    assert(!JSON.stringify(throwingCapabilitySummary).includes('private-capability-state'))

    const malformedFindings = healthyDependencies()
    malformedFindings.readFindings = () => [null, { id: 'bad-1', severity: 'private-severity' },
      finding({ severity: 'not-valid', processName: '{"ruleId":"secret-token"}' })]
    const safeEvents = view.createAgentHandlers(malformedFindings).events(undefined)
    assert(safeEvents.length <= 2)
    assert(!JSON.stringify(safeEvents).includes('private-severity'))
    assert(!JSON.stringify(safeEvents).includes('secret-token'))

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
