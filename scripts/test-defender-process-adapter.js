const { strict: assert } = require('node:assert')
const { EventEmitter } = require('node:events')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-defender-adapter-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')

async function main() {
  const sources = ['malware_types.ts', 'malware_native_adapter.ts']
    .map((name) => join(electronRoot, 'main', 'modules', name))
  const compiled = spawnSync(process.execPath, [compiler,
    '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node', '--esModuleInterop',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (compiled.status !== 0) throw new Error(`${compiled.stdout}${compiled.stderr}`)
  const resolveCompiled = createCompiledModuleResolver(outputRoot, electronRoot)
  const { DefenderMalwareEngine } = require(resolveCompiled('main/modules/malware_native_adapter.ts'))

  const execute = (_file, _args, _options, callback) => {
    const child = new EventEmitter()
    child.kill = () => true
    queueMicrotask(() => callback({ code: 2 }, '', '[Failed][0x80004005] CmdTool: Failed with hr = 0x80004005'))
    return child
  }
  const engine = new DefenderMalwareEngine('C:\\Windows\\MpCmdRun.exe', execute)
  const result = await engine.scanFile('C:\\sample.txt', { timeoutMs: 1000, source: 'quick' })
  assert.equal(result.verdict, 'error', 'MpCmdRun engine failure was misclassified as malware')
  assert.match(result.details, /0x80004005/)
  assert.equal(engine.health().available, false, 'failed Defender engine remained healthy')
  process.stdout.write('Defender process adapter tests passed.\n')
}

main().finally(() => rmSync(outputRoot, { recursive: true, force: true })).catch((error) => {
  process.stderr.write(`${error.stack || error}\n`)
  process.exit(1)
})
