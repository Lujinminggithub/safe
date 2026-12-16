const { strict: assert } = require('assert')
const { mkdtempSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-response-coordinator-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_engine.ts', 'edr_response_store.ts', 'edr_response_coordinator.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR coordinator compilation failed:\n${result.stdout}${result.stderr}`)
}

function finding(response = 'isolate_network') {
  return { id: 'finding-1', schemaVersion: 1, ruleId: 'EDR-C2-001', ruleName: 'test', severity: 'critical', mode: 'block', response,
    timestampMs: 1000, processKey: '42:1000', pid: 42, processName: 'sample.exe', target: '203.0.113.8:443', summary: 'test', evidence: {}, policyGeneration: 7 }
}
function incident() {
  return { schemaVersion: 1, id: 'incident-1', severity: 'critical', status: 'open', ruleIds: ['EDR-NET-001'], findingIds: ['finding-1'],
    processKeys: ['42:1000'], firstSeenMs: 1000, lastSeenMs: 1000, responseIds: [], summary: 'test', evidence: {} }
}
function request(id = 'response-1', overrides = {}) {
  return { schemaVersion: 1, responseId: id, incidentId: 'incident-1', findingId: 'finding-1', action: 'isolate_network', policyGeneration: 7,
    requestedAtMs: 2000, requestedBy: 'rule_engine', target: { managementEndpointCount: 1 }, ...overrides }
}

async function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-coordinator-'))
  try {
    compile()
    const { EdrResponseStore } = require(compiledModule('main/modules/edr_response_store.ts'))
    const { EdrResponseCoordinator } = require(compiledModule('main/modules/edr_response_coordinator.ts'))
    const { createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))
    const policy = createDefaultEdrPolicy()
    policy.policyGeneration = 7
    policy.managementEndpoints.push({ id: 'management-test', purpose: 'management', family: 'ipv4', address: '203.0.113.10',
      prefixLength: 32, protocol: 'tcp', port: 443, expiresAtMs: policy.expiresAtMs })
    const networkRule = policy.rules.find((item) => item.id === 'EDR-C2-001')
    networkRule.mode = 'block'
    networkRule.authorizedActions = ['isolate_network']
    const networkAuthorization = policy.responseAuthorizations.find((item) => item.ruleId === 'EDR-C2-001')
    networkAuthorization.actions = ['isolate_network']
    let calls = 0
    const audits = []
    const findings = new Map([['finding-1', finding()]])
    const incidents = new Map([['incident-1', incident()]])
    const store = new EdrResponseStore(join(storageRoot, 'ok'))
    const coordinator = new EdrResponseCoordinator({
      store, getPolicy: () => policy, getIncident: (id) => incidents.get(id), getFinding: (id) => findings.get(id),
      getCapabilities: () => [
        { id: 'network_isolation', state: 'active' },
        { id: 'process_response', state: 'active' },
        { id: 'file_quarantine', state: 'active' },
      ],
      execute: async () => { calls++; return { isolated: true } }, audit: (value) => audits.push(value), sleep: async () => {},
    })
    const succeeded = await coordinator.run(request())
    assert.equal(succeeded.state, 'succeeded')
    assert.equal(calls, 1)
    assert.equal((await coordinator.run(request())).state, 'succeeded')
    assert.equal(calls, 1, 'duplicate responseId executed twice')
    assert(audits.some((item) => item.type === 'response_action' && item.action === 'succeeded'))

    const rejected = await coordinator.run(request('bad-policy', { policyGeneration: 6 }))
    assert.equal(rejected.state, 'failed')
    assert.equal(rejected.errorCode, 'EDR_POLICY_GENERATION_MISMATCH')
    const noBypass = await coordinator.run(request('no-bypass', { target: { managementEndpointCount: 0 } }))
    assert.equal(noBypass.errorCode, 'EDR_MANAGEMENT_BYPASS_REQUIRED')
    const self = await coordinator.run(request('self', { action: 'terminate_process_tree', target: { pid: process.pid, createTimeMs: 1, selfProtected: true } }))
    assert.equal(self.errorCode, 'EDR_RESPONSE_SELF_PROTECTED')

    const ransomwareFinding = finding('block_operation')
    ransomwareFinding.ruleId = 'EDR-RANSOM-001'
    findings.set('finding-ransomware', { ...ransomwareFinding, id: 'finding-ransomware' })
    incidents.set('incident-ransomware', {
      ...incident(), id: 'incident-ransomware', ruleIds: ['EDR-RANSOM-001'], findingIds: ['finding-ransomware'],
    })
    const ransomwareRule = policy.rules.find((item) => item.id === 'EDR-RANSOM-001')
    ransomwareRule.mode = 'block'
    ransomwareRule.authorizedActions = ['suspend_process_tree', 'quarantine_file']
    const ransomwareAuthorization = policy.responseAuthorizations.find((item) => item.ruleId === 'EDR-RANSOM-001')
    ransomwareAuthorization.actions = ['suspend_process_tree', 'quarantine_file']
    const ransomwareBase = {
      incidentId: 'incident-ransomware', findingId: 'finding-ransomware', target: { processTargetCount: 1 },
    }
    assert.equal((await coordinator.run(request('ransomware-suspend', {
      ...ransomwareBase, action: 'suspend_process_tree',
    }))).state, 'succeeded', 'signed multi-action response rejected suspend')
    assert.equal((await coordinator.run(request('ransomware-quarantine', {
      ...ransomwareBase, action: 'quarantine_file',
    }))).state, 'succeeded', 'signed multi-action response rejected quarantine')

    let attempts = 0
    const retryStore = new EdrResponseStore(join(storageRoot, 'retry'))
    const retry = new EdrResponseCoordinator({
      store: retryStore, getPolicy: () => policy, getIncident: () => incident(), getFinding: () => finding(),
      getCapabilities: () => [{ id: 'network_isolation', state: 'active' }],
      execute: async () => { attempts++; throw new Error('TRANSIENT') }, audit: () => {}, sleep: async () => {}, maxAttempts: 3,
    })
    const failed = await retry.run(request('retry'))
    assert.equal(failed.state, 'failed')
    assert.equal(attempts, 3)
    assert.equal(failed.attempts, 3)
    let timedCalls = 0
    let releaseTimed
    const timed = new EdrResponseCoordinator({
      store: new EdrResponseStore(join(storageRoot, 'timeout')), getPolicy: () => policy,
      getIncident: () => incident(), getFinding: () => finding(),
      getCapabilities: () => [{ id: 'network_isolation', state: 'active' }],
      execute: () => { timedCalls++; return new Promise(resolve => { releaseTimed = resolve }) },
      audit: () => {}, sleep: async () => {}, deadlineMs: 100, maxAttempts: 3,
    })
    // Keep the test alive while the deliberately uncooperative native operation is pending.
    const keepAlive = setInterval(() => {}, 500)
    const uncertain = await timed.run(request('timeout-uncertain'))
    clearInterval(keepAlive)
    releaseTimed({ isolated: true })
    assert.equal(uncertain.errorCode, 'EDR_RESPONSE_TIMEOUT')
    assert.equal(timedCalls, 1, 'timed-out side effect was executed again before cancellation confirmation')
    process.stdout.write('EDR response coordinator tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1 })
