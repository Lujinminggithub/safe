const { strict: assert } = require('node:assert')
const { existsSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.sigma-importer-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'sigma_field_mapping.ts', 'sigma_rule_importer.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`Sigma importer compilation failed:\n${result.stdout}${result.stderr}`)
}

function sigmaRule() {
  return {
    title: 'Encoded PowerShell from an untrusted parent',
    id: '11111111-2222-4333-8444-555555555555',
    status: 'stable',
    description: 'Detects an encoded PowerShell command.',
    author: 'PersonalSafer Test',
    license: 'DRL-1.1',
    date: '2026-08-09',
    references: ['https://example.invalid/sigma-rule'],
    tags: ['attack.execution', 'attack.t1059.001'],
    level: 'high',
    logsource: { category: 'process_creation', product: 'windows' },
    detection: {
      selection: { 'Image|endswith': '\\powershell.exe', 'CommandLine|contains': '-enc' },
      filter_trusted: { 'ParentImage|endswith': '\\trusted.exe' },
      condition: 'selection and not filter_trusted',
    },
  }
}

function main() {
  assert(existsSync(sources[1]), 'sigma_field_mapping.ts is missing')
  assert(existsSync(sources[2]), 'sigma_rule_importer.ts is missing')
  compile()
  const { importSigmaRule, importSigmaRulePack, evaluateSigmaRule } = require(compiledModule('main/modules/sigma_rule_importer.ts'))
  const imported = importSigmaRule(sigmaRule())
  assert.equal(imported.id, 'SIGMA-11111111-2222-4333-8444-555555555555')
  assert.equal(imported.observationType, 'process_start')
  assert.equal(imported.defaultMode, 'audit')
  assert.equal(imported.blockSupported, false)
  assert.equal(imported.author, 'PersonalSafer Test')
  assert.equal(imported.license, 'DRL-1.1')

  assert.equal(evaluateSigmaRule(imported, {
    schemaVersion: 1, type: 'process_start', timestampMs: 1, processName: 'powershell.exe',
    path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    details: { commandLine: 'powershell.exe -EncodedCommand AAA', parentImagePath: 'C:\\Windows\\explorer.exe' },
  }), true)
  assert.equal(evaluateSigmaRule(imported, {
    schemaVersion: 1, type: 'process_start', timestampMs: 1, processName: 'powershell.exe',
    path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    details: { commandLine: 'powershell.exe -enc AAA', parentImagePath: 'C:\\Tools\\trusted.exe' },
  }), false)

  assert.throws(() => importSigmaRule({ ...sigmaRule(), detection: { selection: { Image: 'cmd.exe' }, condition: 'selection | count() > 2' } }),
    /SIGMA_CONDITION_UNSUPPORTED/)
  assert.throws(() => importSigmaRule({ ...sigmaRule(), detection: { selection: { User: 'Administrator' }, condition: 'selection' } }),
    /SIGMA_FIELD_UNSUPPORTED:User/)
  assert.throws(() => importSigmaRule({ ...sigmaRule(), logsource: { category: 'process_creation', product: 'linux' } }),
    /SIGMA_LOGSOURCE_UNSUPPORTED/)
  assert.equal(importSigmaRulePack({ schemaVersion: 1, rules: [sigmaRule()] }).length, 1)
  assert.throws(() => importSigmaRulePack({ schemaVersion: 1, rules: [sigmaRule(), sigmaRule()] }), /SIGMA_RULE_ID_DUPLICATE/)
  process.stdout.write('Sigma rule importer tests passed.\n')
}

try { main() } finally { rmSync(outputRoot, { recursive: true, force: true }) }
