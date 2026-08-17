const { strict: assert } = require('node:assert')
const { existsSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const source = join(electronRoot, 'main', 'modules', 'bounded_storage.ts')
const loggerSource = join(electronRoot, 'main', 'modules', 'logger.ts')
const deliverySource = join(electronRoot, 'main', 'modules', 'delivery_worker.ts')
const installerSource = join(electronRoot, 'build', 'installer.nsh')
const outputRoot = join(electronRoot, '.bounded-storage-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, source],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`bounded storage compilation failed:\n${result.stdout}${result.stderr}`)
}

function directoryBytes(directory) {
  return readdirSync(directory).reduce((total, name) => total + statSync(join(directory, name)).size, 0)
}

function main() {
  assert(existsSync(source), 'bounded_storage.ts is missing')
  const loggerText = require('node:fs').readFileSync(loggerSource, 'utf8')
  const deliveryText = require('node:fs').readFileSync(deliverySource, 'utf8')
  const installerText = require('node:fs').readFileSync(installerSource, 'utf8')
  assert.match(loggerText, /enforceDirectoryBudget/, 'logger does not enforce a directory byte budget')
  assert.match(loggerText, /appendBoundedFile/, 'logger writes without a per-file byte bound')
  assert.doesNotMatch(deliveryText, /appendFileSync/, 'delivery worker still uses unbounded append')
  assert.equal((deliveryText.match(/appendDeliveryJournal\(/g) || []).length, 5,
    'all four delivery journals must use bounded append')
  assert(installerText.includes('$APPDATA\\PersonalSafer\\edr\\malware-signatures'),
    'installer does not provision the SYSTEM-owned malware signature directory')
  assert(installerText.includes('malware-signatures" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"'),
    'malware signature directory ACL is not restricted to SYSTEM and built-in Administrators SIDs')
  compile()
  const directory = mkdtempSync(join(tmpdir(), 'personalsafer-storage-bounds-'))
  try {
    const { appendBoundedFile, enforceDirectoryBudget } = require(compiledModule('main/modules/bounded_storage.ts'))
    const journal = join(directory, 'events.ndjson')
    for (let index = 0; index < 30; index++) appendBoundedFile(journal, `${String(index).padStart(2, '0')}:${'x'.repeat(27)}\n`, {
      maxFileBytes: 128,
      maxArchives: 2,
    })
    const journalFiles = readdirSync(directory).filter((name) => name.startsWith('events.ndjson'))
    assert(journalFiles.length <= 3, 'append-only journal exceeded its archive count')
    assert(journalFiles.every((name) => statSync(join(directory, name)).size <= 128), 'journal segment exceeded byte limit')
    assert(directoryBytes(directory) <= 384, 'journal exceeded total byte budget')

    for (let index = 0; index < 6; index++) writeFileSync(join(directory, `personalsafer-2026-08-${index + 1}.log`), 'z'.repeat(100))
    enforceDirectoryBudget(directory, /^personalsafer-.*\.log$/, 250)
    const logs = readdirSync(directory).filter((name) => /^personalsafer-.*\.log$/.test(name))
    assert(logs.length <= 2, 'log retention did not enforce the directory budget')
    assert(logs.reduce((total, name) => total + statSync(join(directory, name)).size, 0) <= 250,
      'log directory remains above its byte budget')
    process.stdout.write('ProgramData storage bound tests passed.\n')
  } finally {
    rmSync(directory, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
