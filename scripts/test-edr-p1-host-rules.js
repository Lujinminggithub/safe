const { strict: assert } = require('assert')
const { rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-p1-host-rules-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_engine.ts', 'edr_rules/p1_host_rules.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`P1 host rule compilation failed:\n${result.stdout}${result.stderr}`)
}

function observation(type, overrides = {}) {
  return { schemaVersion: 1, type, timestampMs: 10_000, target: 'target', action: 'created', details: {}, ...overrides }
}

function main() {
  try {
    compile()
    const { inspectP1HostObservation } = require(compiledModule('main/modules/edr_rules/p1_host_rules.ts'))
    const actor = { pid: 42, parentPid: 1, createTimeMs: 1000, processKey: '42:1000', parentProcessKey: null,
      imagePath: 'C:\\Temp\\actor.exe', processName: 'actor.exe', available: true, state: 'running', firstSeenMs: 1000,
      lastSeenMs: 10_000, exitTimeMs: null, identity: { signatureTrusted: false, publisher: 'Unknown' } }
    assert(inspectP1HostObservation(observation('task_change', { details: { action: 'C:\\Users\\A\\run.exe', principal: 'SYSTEM', trigger: 'boot', hidden: true } }), actor)
      .some((item) => item.ruleId === 'EDR-TASK-001'))
    assert.equal(inspectP1HostObservation(observation('task_change', { details: { action: 'C:\\Users\\A\\run.exe', principal: 'SYSTEM', trigger: 'boot', hidden: true } }), undefined).length, 0,
      'task persistence was attributed without a verified actor instance')
    assert.equal(inspectP1HostObservation(observation('task_change', { details: { action: 'C:\\Windows\\System32\\defrag.exe', principal: 'SYSTEM', trigger: 'weekly', hidden: false } }), actor).length, 0)
    assert(inspectP1HostObservation(observation('wmi_activity', { details: { filterId: 'f', consumerId: 'c', bindingId: 'b' } }), actor)
      .some((item) => item.ruleId === 'EDR-WMI-001'))
    assert.equal(inspectP1HostObservation(observation('wmi_activity', { details: { filterId: 'f', consumerId: 'c', bindingId: 'b' } }), undefined).length, 0,
      'WMI subscription was attributed without a verified actor instance')
    assert.equal(inspectP1HostObservation(observation('wmi_activity', { details: { filterId: 'f' } }), actor).length, 0)
    assert(inspectP1HostObservation(observation('image_load', { path: 'C:\\Users\\A\\AppData\\Local\\Temp\\bad.dll',
      details: { imageIdentity: { signatureTrusted: false, publisher: 'Unknown' }, hostIdentity: { signatureTrusted: true, publisher: 'Microsoft Corporation' } } }), actor)
      .some((item) => item.ruleId === 'EDR-MODULE-001'))
    assert(inspectP1HostObservation(observation('script_content', { details: { provider: 'amsi', providerAvailable: true,
      verdict: 'malicious', contentSha256: 'a'.repeat(64), documentOrigin: 'internet', childEffect: true } }), actor)
      .some((item) => item.ruleId === 'EDR-SCRIPT-001'))
    assert.equal(inspectP1HostObservation(observation('script_content', { details: { providerAvailable: false, verdict: 'malicious' } }), actor).length, 0)
    assert(inspectP1HostObservation(observation('file_read', { path: 'C:\\Users\\A\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data' }), actor)
      .some((item) => item.ruleId === 'EDR-CRED-003'))
    assert(inspectP1HostObservation(observation('account_change', { details: { enabled: true, administrator: true, name: 'new-admin' } }), actor)
      .some((item) => item.ruleId === 'EDR-ACCOUNT-001'))
    assert(inspectP1HostObservation(observation('persistence_drift', { details: { baselineSigned: true, actorProcessKey: actor.processKey,
      inventoryFamily: 'office_addin', beforeDigest: 'b'.repeat(64), afterDigest: 'c'.repeat(64) } }), actor)
      .some((item) => item.ruleId === 'EDR-BASELINE-001'))
    assert.equal(inspectP1HostObservation(observation('persistence_drift', { details: { baselineSigned: false } }), actor).length, 0)
    process.stdout.write('EDR P1 host rule tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
