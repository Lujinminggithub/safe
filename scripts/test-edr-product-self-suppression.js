const { strict: assert } = require('node:assert')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-self-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const source = join(electronRoot, 'main', 'modules', 'edr_engine.ts')

try {
  const compiled = spawnSync(process.execPath, [compiler,
    '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, source,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (compiled.status !== 0) throw new Error(`${compiled.stdout}${compiled.stderr}`)
  const resolveCompiled = createCompiledModuleResolver(outputRoot, electronRoot)
  const { EdrEngine, createDefaultEdrPolicy } = require(resolveCompiled('main/modules/edr_engine.ts'))
  const productPath = 'C:\\Program Files\\PersonalSafer\\PersonalSafer.exe'
  const productSha256 = 'a'.repeat(64)
  const policy = createDefaultEdrPolicy()
  const defenseRule = policy.rules.find((rule) => rule.id === 'EDR-DEF-001')
  defenseRule.mode = 'block'

  const engine = new EdrEngine({
    policy,
    trustedProductIdentities: [{ path: productPath, sha256: productSha256 }],
    trustedSystemPathPrefixes: ['C:\\Windows'],
    trustedProductChildExecutables: ['powershell.exe', 'conhost.exe'],
  })
  const snapshots = [
    { pid: 100, parentPid: 4, createTimeMs: 1_000, imagePath: productPath,
      processName: 'PersonalSafer.exe', available: true },
    { pid: 101, parentPid: 4, createTimeMs: 1_100, imagePath: 'C:\\Temp\\PersonalSafer.exe',
      processName: 'PersonalSafer.exe', available: true },
    { pid: 102, parentPid: 4, createTimeMs: 1_200, imagePath: productPath,
      processName: 'PersonalSafer.exe', available: true },
    { pid: 103, parentPid: 100, createTimeMs: 1_300,
      imagePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      processName: 'powershell.exe', available: true },
    { pid: 104, parentPid: 103, createTimeMs: 1_400,
      imagePath: 'C:\\Windows\\System32\\conhost.exe', processName: 'conhost.exe', available: true },
    { pid: 105, parentPid: 100, createTimeMs: 1_500,
      imagePath: 'C:\\Temp\\powershell.exe', processName: 'powershell.exe', available: true },
  ]
  engine.reconcileProcesses(snapshots, 2_000)
  engine.enrichProcess('100:1000', { signatureTrusted: false, publisher: '', sha256: productSha256 })
  engine.enrichProcess('101:1100', { signatureTrusted: true, publisher: 'PersonalSafer Test', sha256: productSha256 })
  engine.enrichProcess('102:1200', { signatureTrusted: false, publisher: '', sha256: 'b'.repeat(64) })
  engine.enrichProcess('103:1300', { signatureTrusted: true, publisher: 'Microsoft Windows', sha256: 'c'.repeat(64) })
  engine.enrichProcess('104:1400', { signatureTrusted: true, publisher: 'Microsoft Windows', sha256: 'd'.repeat(64) })
  engine.enrichProcess('105:1500', { signatureTrusted: true, publisher: 'Microsoft Windows', sha256: 'e'.repeat(64) })

  const tamper = (pid, processKey, timestampMs) => engine.ingest({
    schemaVersion: 1,
    type: 'file_write',
    timestampMs,
    processKey,
    pid,
    processName: snapshots.find((item) => item.pid === pid)?.processName || 'unknown.exe',
    target: 'C:\\Program Files\\PersonalSafer\\config.json',
  })

  assert.deepEqual(tamper(100, '100:1000', 3_000), [],
    'trusted installed product activity generated a self-tamper finding')
  assert(tamper(101, '101:1100', 4_000).some((finding) => finding.ruleId === 'EDR-DEF-001'),
    'same-name executable outside the protected install path bypassed detection')
  assert(tamper(102, '102:1200', 5_000).some((finding) => finding.ruleId === 'EDR-DEF-001'),
    'hash-mismatched executable at the product path bypassed detection')
  assert.deepEqual(tamper(103, '103:1300', 6_000), [],
    'trusted Windows maintenance child generated a product self-tamper finding')
  assert.deepEqual(tamper(104, '104:1400', 7_000), [],
    'trusted Windows maintenance grandchild generated a product self-tamper finding')
  assert(tamper(105, '105:1500', 8_000).some((finding) => finding.ruleId === 'EDR-DEF-001'),
    'same-name maintenance child outside the Windows directory bypassed detection')

  process.stdout.write('EDR product self-suppression contract passed.\n')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
}
