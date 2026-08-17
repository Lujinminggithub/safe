const { strict: assert } = require('node:assert')
const { existsSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.community-rule-activation-test-build')
const source = join(electronRoot, 'main', 'modules', 'community_rule_activation.ts')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

try {
  assert(existsSync(source), 'community_rule_activation.ts is missing')
  rmSync(outputRoot, { recursive: true, force: true })
  const compile = spawnSync(process.execPath, [join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc'),
    '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node', '--strict', '--skipLibCheck',
    '--rootDir', electronRoot, '--outDir', outputRoot, source], { cwd: electronRoot, encoding: 'utf8' })
  if (compile.status !== 0) throw new Error(`community activation compilation failed:\n${compile.stdout}${compile.stderr}`)
  const { parseCommunityRuleActivationRequest } = require(compiledModule('main/modules/community_rule_activation.ts'))
  assert.deepEqual(parseCommunityRuleActivationRequest({ kind: 'sigma', stageName: 'sigma-2026.08.09.1' }),
    { kind: 'sigma', stageName: 'sigma-2026.08.09.1' })
  for (const invalid of [
    { kind: 'sigma', stageName: '..\\outside' },
    { kind: 'sigma', stageName: 'C:\\Temp\\rules' },
    { kind: 'sigma', stageName: 'https://example.invalid/rules' },
    { kind: 'unknown', stageName: 'rules' },
    { kind: 'sigma', stageName: 'rules', path: 'C:\\Temp' },
  ]) assert.throws(() => parseCommunityRuleActivationRequest(invalid), /COMMUNITY_RULE_ACTIVATION_INVALID/)

  const broker = require('node:fs').readFileSync(join(electronRoot, 'main', 'modules', 'system_broker.ts'), 'utf8')
  assert(broker.includes("case 'community.rules.activate':"), 'broker activation dispatch is missing')
  assert(broker.includes("if (kind === 'sigma') requireEdrRuntime().setSigmaRules"), 'Sigma hot activation is missing')
  assert(broker.includes("if (kind === 'yara-x') await restartMalwareProtection()"), 'YARA-X hot activation is missing')
  assert(broker.includes("if (kind === 'reputation')"), 'reputation hot activation is missing')
  process.stdout.write('Community rule activation tests passed.\n')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
}
