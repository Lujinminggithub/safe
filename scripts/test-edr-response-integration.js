const { strict: assert } = require('assert')
const { mkdtempSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-response-integration-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = [
  'edr_types.ts', 'edr_engine.ts', 'edr_response_store.ts', 'edr_response_coordinator.ts', 'edr_response_adapter.ts',
].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR response integration compilation failed:\n${result.stdout}${result.stderr}`)
}

async function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-response-integration-'))
  try {
    compile()
    assert(require('fs').readFileSync(sources[4], 'utf8').includes("finding.evidence.rollbackSupported === true"),
      'response adapter schedules persistence rollback without complete recovery evidence')
    const { createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))
    const { EdrResponseStore } = require(compiledModule('main/modules/edr_response_store.ts'))
    const { EdrResponseCoordinator } = require(compiledModule('main/modules/edr_response_coordinator.ts'))
    const { EdrResponseAdapter } = require(compiledModule('main/modules/edr_response_adapter.ts'))
    const policy = createDefaultEdrPolicy()
    policy.policyGeneration = 19
    policy.managementEndpoints = [{ id: 'management', purpose: 'management', family: 'ipv4', address: '203.0.113.10',
      prefixLength: 32, protocol: 'tcp', port: 443, expiresAtMs: policy.expiresAtMs }]
    const rule = policy.rules.find((item) => item.id === 'EDR-RANSOM-001')
    rule.mode = 'block'
    rule.response = 'block_operation'
    rule.authorizedActions = ['suspend_process_tree', 'quarantine_file', 'isolate_network']
    const authorization = policy.responseAuthorizations.find((item) => item.ruleId === rule.id)
    authorization.actions = [...rule.authorizedActions]
    const finding = { id: 'finding-ransom-1', schemaVersion: 1, ruleId: rule.id, ruleName: rule.name, severity: 'critical',
      mode: 'block', response: 'block_operation', timestampMs: 5_000, processKey: '42:1000', pid: 42,
      processName: 'bad.exe', target: 'C:\\Users\\USER\\Documents\\latest.locked', summary: 'burst',
      evidence: { replacementPattern: 'extension-change' }, policyGeneration: 19 }
    const incident = { schemaVersion: 1, id: 'incident-1', severity: 'critical', status: 'open', ruleIds: [rule.id],
      findingIds: [finding.id], processKeys: [finding.processKey], firstSeenMs: 5_000, lastSeenMs: 5_000,
      responseIds: [], summary: 'ransomware', evidence: {} }
    const targets = [
      { pid: 42, createTimeMs: 1000, processKey: '42:1000', processName: 'bad.exe', imagePath: 'C:\\Temp\\bad.exe' },
      { pid: 43, createTimeMs: 1100, processKey: '43:1100', processName: 'child.exe', imagePath: 'C:\\Temp\\child.exe' },
    ]
    const executed = []
    const attached = []
    const store = new EdrResponseStore(storageRoot)
    const coordinator = new EdrResponseCoordinator({
      store, getPolicy: () => policy, getIncident: (id) => id === incident.id ? incident : undefined,
      getFinding: (id) => id === finding.id ? finding : undefined,
      getCapabilities: () => ['process_response', 'file_quarantine', 'network_isolation'].map((id) => ({ id, state: 'active' })),
      execute: async (record) => { executed.push(record); return { success: true } }, audit: () => {}, sleep: async () => {},
    })
    const adapter = new EdrResponseAdapter({
      coordinator, getPolicy: () => policy, getIncidents: () => [incident], getProcessTreeTargets: () => targets,
      onResponse: (record) => attached.push(record.responseId),
    })
    const records = await adapter.handleFindings([finding])
    assert.deepEqual(records.map((item) => item.action), ['suspend_process_tree', 'quarantine_file', 'isolate_network'])
    assert(records.every((item) => item.state === 'succeeded'))
    assert.equal(executed[0].target.processTargetCount, 2)
    assert.match(executed[0].target.processTargetsJson, /"createTimeMs":1100/)
    assert.equal(executed[2].target.managementEndpointCount, 1)
    const ids = records.map((item) => item.responseId)
    assert.deepEqual((await adapter.handleFindings([finding])).map((item) => item.responseId), ids)
    assert.equal(executed.length, 3, 'duplicate finding repeated destructive response actions')
    assert.deepEqual(attached, ids, 'duplicate finding repeated response notification/audit attachment')

    const auditFinding = { ...finding, id: 'finding-audit', mode: 'audit' }
    assert.deepEqual(await adapter.handleFindings([auditFinding]), [])
    const selfFinding = { ...finding, id: 'finding-self', processKey: '50:2000', pid: 50, processName: 'PersonalSafer.exe' }
    const selfIncident = { ...incident, id: 'incident-self', findingIds: [selfFinding.id] }
    const selfAdapter = new EdrResponseAdapter({
      coordinator, getPolicy: () => policy, getIncidents: () => [selfIncident],
      getProcessTreeTargets: () => [{ pid: 50, createTimeMs: 2000, processKey: '50:2000', processName: 'PersonalSafer.exe', imagePath: 'C:\\Program Files\\PersonalSafer\\PersonalSafer.exe' }],
    })
    assert.deepEqual(await selfAdapter.handleFindings([selfFinding]), [], 'self-protected response was scheduled')
    process.stdout.write('EDR response integration tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1 })
