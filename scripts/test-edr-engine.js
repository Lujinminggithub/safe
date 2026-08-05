const { strict: assert } = require('assert')
const { existsSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = [
  join(electronRoot, 'main', 'modules', 'edr_types.ts'),
  join(electronRoot, 'main', 'modules', 'edr_engine.ts'),
]

function compileEngine() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [
    compiler,
    '--target', 'ES2022',
    '--module', 'commonjs',
    '--moduleResolution', 'node',
    '--strict',
    '--skipLibCheck',
    '--outDir', outputRoot,
    ...sources,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) {
    throw new Error(`EDR test compilation failed:\n${result.stdout}${result.stderr}`)
  }
}

function main() {
  try {
    assert(existsSync(sources[0]), 'edr_types.ts is missing')
    assert(existsSync(sources[1]), 'edr_engine.ts is missing')
    compileEngine()
    const { EdrEngine } = require(join(outputRoot, 'edr_engine.js'))
    const engine = new EdrEngine({ maxProcesses: 3, maxFindings: 20 })

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 42, parentPid: 1, createTimeMs: 100, imagePath: 'C:\\a.exe', processName: 'a.exe', available: true },
    ], 100)
    assert.equal(engine.getProcess('42:100').state, 'running')
    assert.equal(engine.getParent('42:100').processKey, '1:1')

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 42, parentPid: 1, createTimeMs: 200, imagePath: 'C:\\b.exe', processName: 'b.exe', available: true },
    ], 200)
    assert.equal(engine.getProcess('42:100').state, 'exited')
    assert.equal(engine.getProcess('42:200').state, 'running')

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 43, parentPid: 1, createTimeMs: 300, imagePath: 'C:\\c.exe', processName: 'c.exe', available: true },
      { pid: 44, parentPid: 1, createTimeMs: 400, imagePath: 'C:\\d.exe', processName: 'd.exe', available: true },
    ], 400)
    assert(engine.getProcesses().length <= 3, 'process graph exceeded configured bound')
    assert(engine.getStatus().capabilities.some((item) => item.id === 'process_snapshot'))

    process.stdout.write('EDR engine process graph tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
