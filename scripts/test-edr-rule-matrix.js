const { strict: assert } = require('assert')
const { existsSync, readFileSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-rule-matrix-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const catalogSource = join(electronRoot, 'main', 'modules', 'edr_rule_catalog.ts')
const typesSource = join(electronRoot, 'main', 'modules', 'edr_types.ts')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)
const coverage = {
  'scripts/test-edr-p0-process-rules.js': ['EDR-PROC-001', 'EDR-PROC-002', 'EDR-PROC-003'],
  'scripts/test-edr-p0-credential-rules.js': ['EDR-MEM-001', 'EDR-CRED-001', 'EDR-CRED-002'],
  'scripts/test-edr-p0-persistence-rules.js': ['EDR-PERSIST-001', 'EDR-PERSIST-002', 'EDR-PERSIST-003', 'EDR-DEF-001', 'EDR-DRV-001'],
  'scripts/test-edr-p0-ransomware-rules.js': ['EDR-RANSOM-001', 'EDR-RANSOM-002'],
  'scripts/test-edr-p1-host-rules.js': ['EDR-TASK-001', 'EDR-WMI-001', 'EDR-MODULE-001', 'EDR-SCRIPT-001', 'EDR-CRED-003', 'EDR-ACCOUNT-001', 'EDR-BASELINE-001'],
  'scripts/test-edr-p1-sequence-rules.js': ['EDR-LATERAL-001', 'EDR-EXFIL-001', 'EDR-C2-001', 'EDR-DISCOVERY-001'],
}

function main() {
  try {
    rmSync(outputRoot, { recursive: true, force: true })
    const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
      '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, typesSource, catalogSource],
    { cwd: electronRoot, encoding: 'utf8' })
    if (result.status !== 0) throw new Error('EDR matrix compilation failed:\n' + result.stdout + result.stderr)
    const { EDR_RULE_CATALOG } = require(compiledModule('main/modules/edr_rule_catalog.ts'))
    assert.equal(EDR_RULE_CATALOG.length, 24, 'matrix must cover all 13 P0 and 11 P1 rules')
    const covered = new Set()
    for (const [relativePath, ruleIds] of Object.entries(coverage)) {
      const path = join(root, relativePath)
      assert(existsSync(path), 'matrix test file is missing: ' + relativePath)
      const text = readFileSync(path, 'utf8')
      for (const ruleId of ruleIds) {
        assert(text.includes(ruleId), ruleId + ' has no executable matrix assertion in ' + relativePath)
        assert(!covered.has(ruleId), ruleId + ' is assigned to multiple primary matrix suites')
        covered.add(ruleId)
      }
    }
    for (const rule of EDR_RULE_CATALOG) {
      assert(covered.has(rule.id), rule.id + ' is absent from the rule matrix')
      assert(rule.attackTechniques.length > 0 && rule.requiredEvidence.length >= 3)
      if (rule.stage === 'P1') {
        assert.equal(rule.defaultMode, 'audit')
        assert.equal(rule.blockSupported, false)
      }
    }
    const document = join(root, 'docs', 'validation', 'edr-p0-p1-rules-2026-08-07.md')
    assert(existsSync(document), 'Chinese EDR validation matrix is missing')
    const text = readFileSync(document, 'utf8')
    for (const rule of EDR_RULE_CATALOG) assert(text.includes(rule.id), rule.id + ' is absent from the validation document')
    for (const gate of ['Driver Verifier', 'Broker 中断', '磁盘满', '掉电恢复', '升级和卸载', 'critical event loss']) {
      assert(text.includes(gate), 'real-environment gate is absent: ' + gate)
    }
    process.stdout.write('EDR complete rule validation matrix passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
