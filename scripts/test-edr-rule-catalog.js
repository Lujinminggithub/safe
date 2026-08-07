const { strict: assert } = require('assert')
const { existsSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-rule-catalog-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_rule_catalog.ts', 'edr_rule_health.ts', 'edr_engine.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR rule catalog compilation failed:\n${result.stdout}${result.stderr}`)
}

function main() {
  try {
    assert(existsSync(sources[1]), 'edr_rule_catalog.ts is missing')
    assert(existsSync(sources[2]), 'edr_rule_health.ts is missing')
    compile()
    const { EDR_RULE_CATALOG } = require(compiledModule('main/modules/edr_rule_catalog.ts'))
    const { EdrRuleHealthTracker } = require(compiledModule('main/modules/edr_rule_health.ts'))
    const { createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))

    assert.equal(EDR_RULE_CATALOG.length, 24, 'catalog does not contain all P0/P1 rules')
    assert.equal(EDR_RULE_CATALOG.filter((rule) => rule.stage === 'P0').length, 13)
    assert.equal(EDR_RULE_CATALOG.filter((rule) => rule.stage === 'P1').length, 11)
    assert.equal(new Set(EDR_RULE_CATALOG.map((rule) => rule.id)).size, 24, 'rule IDs are not unique')
    assert(EDR_RULE_CATALOG.every((rule) => rule.version > 0 && rule.attackTechniques.length > 0))
    assert(EDR_RULE_CATALOG.every((rule) => rule.requiredCapabilities.length > 0 && rule.requiredEvidence.length > 0))

    const expectedP0 = [
      'EDR-PROC-001', 'EDR-PROC-002', 'EDR-PROC-003', 'EDR-MEM-001', 'EDR-CRED-001', 'EDR-CRED-002',
      'EDR-PERSIST-001', 'EDR-PERSIST-002', 'EDR-PERSIST-003', 'EDR-DEF-001', 'EDR-RANSOM-001',
      'EDR-RANSOM-002', 'EDR-DRV-001',
    ]
    const expectedP1 = [
      'EDR-TASK-001', 'EDR-WMI-001', 'EDR-MODULE-001', 'EDR-SCRIPT-001', 'EDR-CRED-003', 'EDR-ACCOUNT-001',
      'EDR-LATERAL-001', 'EDR-EXFIL-001', 'EDR-C2-001', 'EDR-BASELINE-001', 'EDR-DISCOVERY-001',
    ]
    assert.deepEqual(EDR_RULE_CATALOG.filter((rule) => rule.stage === 'P0').map((rule) => rule.id), expectedP0)
    assert.deepEqual(EDR_RULE_CATALOG.filter((rule) => rule.stage === 'P1').map((rule) => rule.id), expectedP1)

    const policy = createDefaultEdrPolicy()
    assert.equal(policy.rulePackVersion, '2.0.0')
    assert.equal(policy.rules.length, 24)
    assert.equal(policy.ransomwareWindowMs, 10_000)
    assert.equal(policy.ransomwareDistinctFileThreshold, 20)
    assert.equal(policy.ransomwareDistinctDirectoryThreshold, 3)
    assert.equal(policy.scriptChainWindowMs, 60_000)
    assert.equal(policy.archiveExfilWindowMs, 10 * 60_000)
    assert.equal(policy.lateralMovementWindowMs, 5 * 60_000)
    assert.equal(policy.c2ObservationWindowMs, 30 * 60_000)
    assert.equal(policy.incidentCooldownMs, 30_000)

    const blocking = policy.rules.filter((rule) => rule.mode === 'block').map((rule) => rule.id)
    assert.deepEqual(blocking, [
      'EDR-CRED-001', 'EDR-CRED-002', 'EDR-PERSIST-001', 'EDR-PERSIST-002', 'EDR-PERSIST-003',
      'EDR-DEF-001', 'EDR-RANSOM-002', 'EDR-DRV-001',
    ])
    assert(policy.rules.filter((rule) => rule.mode === 'block').every((rule) => rule.blockSupported))
    assert(policy.rules.filter((rule) => rule.mode !== 'block').every((rule) => rule.mode === 'audit'))

    const tracker = new EdrRuleHealthTracker(EDR_RULE_CATALOG)
    let health = tracker.snapshot(policy, [
      { id: 'process_snapshot', state: 'active' },
      { id: 'file_sensor', state: 'degraded' },
    ], 1000)
    assert.equal(health.find((item) => item.ruleId === 'EDR-PROC-001').state, 'active')
    assert.equal(health.find((item) => item.ruleId === 'EDR-RANSOM-001').state, 'degraded')
    assert.equal(health.find((item) => item.ruleId === 'EDR-CRED-001').state, 'unsupported')
    tracker.recordEvaluation('EDR-PROC-001', { timestampMs: 1100, matched: true, excepted: false })
    tracker.recordEvaluation('EDR-PROC-001', { timestampMs: 1200, matched: false, excepted: true })
    health = tracker.snapshot(policy, [{ id: 'process_snapshot', state: 'active' }], 1300)
    const processHealth = health.find((item) => item.ruleId === 'EDR-PROC-001')
    assert.equal(processHealth.evaluationCount, 2)
    assert.equal(processHealth.matchCount, 1)
    assert.equal(processHealth.exceptionCount, 1)
    assert.equal(processHealth.lastEvaluatedMs, 1200)

    process.stdout.write('EDR complete rule catalog tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
