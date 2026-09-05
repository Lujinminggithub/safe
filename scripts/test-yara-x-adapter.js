const { strict: assert } = require('node:assert')
const { createHash } = require('node:crypto')
const { EventEmitter } = require('node:events')
const { existsSync, mkdtempSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.yara-x-adapter-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['malware_types.ts', 'yara_x_adapter.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`YARA-X adapter compilation failed:\n${result.stdout}${result.stderr}`)
}

function fakeExecutor(output, calls) {
  return (file, args, options, callback) => {
    calls.push({ file, args, options })
    const child = new EventEmitter()
    child.kill = () => true
    queueMicrotask(() => callback(null, output, ''))
    return child
  }
}

async function main() {
  assert(existsSync(sources[1]), 'yara_x_adapter.ts is missing')
  compile()
  const { YaraXProcessMalwareEngine } = require(compiledModule('main/modules/yara_x_adapter.ts'))
  const testRoot = mkdtempSync(join(tmpdir(), 'ps-yara-x-'))
  try {
    const executable = join(testRoot, 'yr.exe')
    const rules = join(testRoot, 'main.yar')
    const sample = join(testRoot, 'sample.bin')
    writeFileSync(executable, '')
    writeFileSync(rules, 'rule test { condition: false }')
    writeFileSync(sample, 'sample')
    const calls = []
    const output = `${JSON.stringify({ path: sample, rules: [{ identifier: 'MAL_Test', namespace: 'default', metadata: { severity: 90 } }] })}\n`
    const executableSha256 = createHash('sha256').update('').digest('hex')
    const engine = new YaraXProcessMalwareEngine({ executable, executableSha256, rulesPath: rules, signaturesVersion: '2026.08.09.1', maxFileBytes: 16 }, fakeExecutor(output, calls))
    assert.equal(engine.health().available, true)
    const result = await engine.scanFile(sample, { source: 'custom', timeoutMs: 1000 })
    assert.equal(result.verdict, 'malicious')
    assert.equal(result.threatName, 'MAL_Test')
    assert.deepEqual(calls[0].args.slice(0, 4), ['scan', '--output-format=ndjson', '--print-meta', rules])
    assert.equal(calls[0].args[4], sample)
    assert.equal(calls[0].options.shell, false)
    assert.equal(calls[0].options.windowsHide, true)

    const currentOutput = `${JSON.stringify({ path: sample, rules: [{ identifier: 'community_loader',
      meta: [['description', 'test'], ['severity', 90]] }] })}\n`
    const currentEngine = new YaraXProcessMalwareEngine({ executable, executableSha256, rulesPath: rules,
      signaturesVersion: '2026.08.10.1', maxFileBytes: 16 }, fakeExecutor(currentOutput, []))
    const currentResult = await currentEngine.scanFile(sample, { source: 'custom', timeoutMs: 1000 })
    assert.equal(currentResult.verdict, 'malicious', 'YARA-X 1.19 meta arrays must preserve severity')

    let bufferTarget = ''
    const bufferEngine = new YaraXProcessMalwareEngine({ executable, executableSha256, rulesPath: rules, signaturesVersion: '1', maxFileBytes: 16 },
      (file, args, options, callback) => {
        bufferTarget = args[4]
        const child = new EventEmitter()
        child.kill = () => true
        queueMicrotask(() => callback(null, '', ''))
        return child
      })
    const clean = await bufferEngine.scanBuffer(Buffer.from('clean'), 'sample.bin', { source: 'realtime', timeoutMs: 1000 })
    assert.equal(clean.verdict, 'clean')
    assert.equal(existsSync(bufferTarget), false, 'buffer scan temporary file was not removed')

    writeFileSync(sample, Buffer.alloc(17))
    const oversized = await engine.scanFile(sample, { source: 'custom', timeoutMs: 1000 })
    assert.equal(oversized.verdict, 'unsupported')
    assert.equal(oversized.details, 'MALWARE_YARA_X_FILE_SIZE_LIMIT')

    const tampered = new YaraXProcessMalwareEngine({ executable, executableSha256: 'f'.repeat(64), rulesPath: rules,
      signaturesVersion: '1', maxFileBytes: 16 }, fakeExecutor('', []))
    assert.equal(tampered.health().available, false)
    assert.equal(tampered.health().details, 'MALWARE_YARA_X_EXECUTABLE_HASH_MISMATCH')
    process.stdout.write('YARA-X adapter tests passed.\n')
  } finally {
    rmSync(testRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
