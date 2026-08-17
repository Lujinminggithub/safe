const { strict: assert } = require('node:assert')
const { createHash } = require('node:crypto')
const { EventEmitter } = require('node:events')
const { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.clamav-adapter-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['malware_types.ts', 'clamav_process_adapter.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`ClamAV adapter compilation failed:\n${result.stdout}${result.stderr}`)
}

function executor(exitCode, output, calls) {
  return (file, args, options, callback) => {
    calls.push({ file, args, options })
    const child = new EventEmitter()
    child.kill = () => true
    queueMicrotask(() => callback(exitCode === 0 ? null : { code: exitCode }, output, ''))
    return child
  }
}

async function main() {
  assert(existsSync(sources[1]), 'clamav_process_adapter.ts is missing')
  compile()
  const { ClamAvProcessMalwareEngine } = require(compiledModule('main/modules/clamav_process_adapter.ts'))
  const testRoot = mkdtempSync(join(tmpdir(), 'ps-clamav-'))
  try {
    const scanner = join(testRoot, 'clamscan.exe')
    const updater = join(testRoot, 'freshclam.exe')
    const sample = join(testRoot, 'eicar.com')
    const databasePath = join(testRoot, 'database')
    const updaterConfigPath = join(testRoot, 'freshclam.conf')
    mkdirSync(databasePath)
    writeFileSync(updaterConfigPath, `DatabaseDirectory ${databasePath}\n`)
    writeFileSync(scanner, 'scanner')
    writeFileSync(updater, 'updater')
    writeFileSync(sample, 'X5O!P%@AP')
    const scannerSha256 = createHash('sha256').update('scanner').digest('hex')
    const updaterSha256 = createHash('sha256').update('updater').digest('hex')
    const calls = []
    const awaitingDatabase = new ClamAvProcessMalwareEngine({ scannerPath: scanner, scannerSha256, updaterPath: updater,
      updaterSha256, signaturesVersion: 'daily-1', databasePath, updaterConfigPath,
      maxFileBytes: 1024 }, executor(0, '', []))
    assert.equal(awaitingDatabase.health().available, false)
    assert.equal(awaitingDatabase.health().details, 'MALWARE_CLAMAV_DATABASE_UNAVAILABLE')
    assert.equal((await awaitingDatabase.scanFile(sample, { source: 'custom', timeoutMs: 1000 })).verdict, 'unsupported')

    writeFileSync(join(databasePath, 'daily.cvd'), 'database')
    const engine = new ClamAvProcessMalwareEngine({ scannerPath: scanner, scannerSha256, updaterPath: updater,
      updaterSha256, signaturesVersion: 'daily-1', databasePath, updaterConfigPath,
      maxFileBytes: 1024 }, executor(1, `${sample}: Win.Test.EICAR_HDB-1 FOUND\n`, calls))
    const result = await engine.scanFile(sample, { source: 'custom', timeoutMs: 1000 })
    assert.equal(result.verdict, 'malicious')
    assert.equal(result.threatName, 'Win.Test.EICAR_HDB-1')
    assert.deepEqual(calls[0].args, ['--no-summary', '--stdout', `--database=${databasePath}`, sample])
    assert.equal(calls[0].options.shell, false)

    const updateCalls = []
    const updateEngine = new ClamAvProcessMalwareEngine({ scannerPath: scanner, scannerSha256, updaterPath: updater,
      updaterSha256, signaturesVersion: 'daily-1', databasePath, updaterConfigPath,
      maxFileBytes: 1024 }, executor(0, 'Database updated', updateCalls))
    const updated = await updateEngine.updateSignatures()
    assert.equal(updated.success, true)
    assert.deepEqual(updateCalls[0].args, ['--stdout', `--datadir=${databasePath}`, `--config-file=${updaterConfigPath}`])

    const tampered = new ClamAvProcessMalwareEngine({ scannerPath: scanner, scannerSha256: 'f'.repeat(64), updaterPath: updater,
      updaterSha256, signaturesVersion: '', databasePath, updaterConfigPath, maxFileBytes: 1024 }, executor(0, '', []))
    assert.equal(tampered.health().available, false)
    assert.equal(tampered.health().details, 'MALWARE_CLAMAV_SCANNER_HASH_MISMATCH')
    process.stdout.write('ClamAV process adapter tests passed.\n')
  } finally {
    rmSync(testRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1 })
