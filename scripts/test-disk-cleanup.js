const { strict: assert } = require('assert')
const { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, symlinkSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-cleanup-build-'))
const fixtureRoot = mkdtempSync(join(tmpdir(), 'personalsafer-cleanup-fixture-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const bundledTypeRoots = join(process.env.USERPROFILE || '', '.cache', 'codex-runtimes',
  'codex-primary-runtime', 'dependencies', 'node', 'node_modules', '@types')

function compile() {
  const result = spawnSync(process.execPath, [
    compiler,
    join(electronRoot, 'main', 'modules', 'disk_cleanup.ts'),
    '--outDir', outputRoot,
    '--module', 'commonjs',
    '--target', 'ES2022',
    '--moduleResolution', 'node',
    '--esModuleInterop',
    '--skipLibCheck',
    '--strict',
    '--typeRoots', bundledTypeRoots,
    '--types', 'node',
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stdout || result.stderr || 'disk cleanup compilation failed')
}

async function main() {
  compile()
  const { DiskCleanupService, CLEANUP_RULE_IDS } = require(join(outputRoot, 'disk_cleanup.js'))
  assert.deepEqual(CLEANUP_RULE_IDS, ['user-temp', 'windows-temp', 'go-build', 'npm-cache', 'vscode-cache'])

  const local = join(fixtureRoot, 'profile', 'AppData', 'Local')
  const roaming = join(fixtureRoot, 'profile', 'AppData', 'Roaming')
  const windows = join(fixtureRoot, 'Windows')
  const outside = join(fixtureRoot, 'outside')
  mkdirSync(join(local, 'Temp', 'nested'), { recursive: true })
  mkdirSync(join(local, 'go-build'), { recursive: true })
  mkdirSync(join(local, 'npm-cache'), { recursive: true })
  mkdirSync(join(roaming, 'Code', 'Cache'), { recursive: true })
  mkdirSync(join(roaming, 'Code', 'User'), { recursive: true })
  mkdirSync(join(windows, 'Temp'), { recursive: true })
  mkdirSync(outside, { recursive: true })
  writeFileSync(join(local, 'Temp', 'nested', 'a.bin'), Buffer.alloc(11))
  writeFileSync(join(local, 'go-build', 'b.bin'), Buffer.alloc(13))
  writeFileSync(join(local, 'npm-cache', 'c.bin'), Buffer.alloc(17))
  writeFileSync(join(roaming, 'Code', 'Cache', 'd.bin'), Buffer.alloc(19))
  writeFileSync(join(roaming, 'Code', 'User', 'settings.json'), Buffer.alloc(23))
  writeFileSync(join(windows, 'Temp', 'e.bin'), Buffer.alloc(29))
  writeFileSync(join(outside, 'must-survive.bin'), Buffer.alloc(31))
  try { symlinkSync(outside, join(local, 'Temp', 'outside-link'), 'junction') } catch {}

  let now = 1_000_000
  const service = new DiskCleanupService({
    resolveRoots: async () => ({ localAppData: local, roamingAppData: roaming, windowsDirectory: windows }),
    now: () => now,
    auditPath: join(fixtureRoot, 'cleanup-audit.jsonl'),
    limits: { maxEntries: 1000, maxRuntimeMs: 10_000, planTtlMs: 60_000 },
  })

  await assert.rejects(() => service.scan(['C:\\']), /CLEANUP_RULE_ID_INVALID/)
  const plan = await service.scan(['user-temp', 'vscode-cache'])
  assert.equal(plan.rules.length, 2)
  assert.equal(plan.totalBytes, 30)
  assert.equal(plan.totalFiles, 2)
  assert.match(plan.planId, /^cleanup-[A-Fa-f0-9-]{36}$/)
  assert.match(plan.digest, /^[a-f0-9]{64}$/)
  assert.equal(readFileSync(join(outside, 'must-survive.bin')).length, 31)
  assert.equal(readFileSync(join(roaming, 'Code', 'User', 'settings.json')).length, 23)

  await assert.rejects(
    () => service.execute({ planId: plan.planId, digest: '0'.repeat(64) }),
    /CLEANUP_PLAN_DIGEST_MISMATCH/,
  )
  const result = await service.execute({ planId: plan.planId, digest: plan.digest })
  assert.equal(result.deletedFiles, 2)
  assert.equal(result.releasedBytes, 30)
  assert.equal(result.failedItems, 0)
  assert.equal(readFileSync(join(outside, 'must-survive.bin')).length, 31)
  assert.equal(readFileSync(join(roaming, 'Code', 'User', 'settings.json')).length, 23)
  await assert.rejects(() => service.execute({ planId: plan.planId, digest: plan.digest }), /CLEANUP_PLAN_NOT_FOUND/)

  const expiring = await service.scan(['go-build'])
  now += 60_001
  await assert.rejects(() => service.execute({ planId: expiring.planId, digest: expiring.digest }), /CLEANUP_PLAN_EXPIRED/)

  const audit = readFileSync(join(fixtureRoot, 'cleanup-audit.jsonl'), 'utf8')
  assert.match(audit, /"event":"cleanup.execute"/)
  assert.ok(!audit.includes('must-survive.bin'), 'audit leaked individual file paths')
  process.stdout.write('Disk cleanup contract passed.\n')
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exitCode = 1
}).finally(() => {
  rmSync(outputRoot, { recursive: true, force: true })
  rmSync(fixtureRoot, { recursive: true, force: true })
})
