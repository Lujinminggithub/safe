const { strict: assert } = require('assert')
const { readFileSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-local-sensor-process-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const source = join(electronRoot, 'main', 'modules', 'edr_local_sensor_process.ts')
const sensorTypes = join(electronRoot, 'main', 'modules', 'edr_local_sensors.ts')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--esModuleInterop', '--strict', '--skipLibCheck', '--types', 'node',
    '--rootDir', electronRoot, '--outDir', outputRoot, source, sensorTypes],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR local sensor process compilation failed:\n${result.stdout}${result.stderr}`)
}

const snapshot = {
  tasks: { state: 'active', details: 'tasks ready', items: [] },
  wmi: { state: 'active', details: 'wmi ready', items: [] },
  accounts: { state: 'active', details: 'accounts ready', items: [] },
  persistence: { state: 'active', details: 'persistence ready', items: [] },
}

function executor(result, calls) {
  return (file, args, options, callback) => {
    calls.push({ file, args, options })
    setImmediate(() => callback(result.error || null, result.stdout || '', result.stderr || ''))
    return { pid: 7312 }
  }
}

async function main() {
  try {
    compile()
    const { EdrLocalSensorProcess } = require(compiledModule('main/modules/edr_local_sensor_process.ts'))
    const calls = []
    const runner = new EdrLocalSensorProcess({
      executablePath: 'C:\\Program Files\\PersonalSafer\\PersonalSafer.exe',
      brokerEntryPath: 'C:\\Program Files\\PersonalSafer\\resources\\broker-runtime\\broker_entry.js',
      execFile: executor({ stdout: JSON.stringify(snapshot) }, calls),
    })
    const first = runner.capture(false)
    const second = runner.capture(true)
    assert.equal(first, second, 'concurrent snapshot requests did not share one worker')
    assert.deepEqual(await first, snapshot)
    assert.equal(calls.length, 1)
    assert.equal(calls[0].file, 'C:\\Program Files\\PersonalSafer\\PersonalSafer.exe')
    assert.deepEqual(calls[0].args, [
      'C:\\Program Files\\PersonalSafer\\resources\\broker-runtime\\broker_entry.js',
      '--edr-local-snapshot-worker',
      '0',
    ])
    assert.equal(calls[0].options.shell, false)
    assert.equal(calls[0].options.windowsHide, true)
    assert.equal(calls[0].options.timeout, 45_000)
    assert.equal(calls[0].options.maxBuffer, 8 * 1024 * 1024)
    assert.equal(calls[0].options.env.ELECTRON_RUN_AS_NODE, '1')

    const invalid = new EdrLocalSensorProcess({
      executablePath: 'app.exe', brokerEntryPath: 'broker.js',
      execFile: executor({ stdout: '{invalid' }, []),
    })
    await assert.rejects(() => invalid.capture(false), /EDR_LOCAL_SENSOR_WORKER_INVALID_JSON/)

    const incomplete = new EdrLocalSensorProcess({
      executablePath: 'app.exe', brokerEntryPath: 'broker.js',
      execFile: executor({ stdout: JSON.stringify({ tasks: snapshot.tasks }) }, []),
    })
    await assert.rejects(() => incomplete.capture(false), /EDR_LOCAL_SENSOR_WORKER_INVALID_SNAPSHOT/)

    const crashed = new EdrLocalSensorProcess({
      executablePath: 'app.exe', brokerEntryPath: 'broker.js',
      execFile: executor({ error: Object.assign(new Error('exit 23'), { code: 23 }), stderr: 'native failure' }, []),
    })
    await assert.rejects(() => crashed.capture(false), /EDR_LOCAL_SENSOR_WORKER_EXIT:23:native failure/)

    const timedOut = new EdrLocalSensorProcess({
      executablePath: 'app.exe', brokerEntryPath: 'broker.js',
      execFile: executor({ error: Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }) }, []),
    })
    await assert.rejects(() => timedOut.capture(false), /EDR_LOCAL_SENSOR_WORKER_TIMEOUT/)

    const oversized = new EdrLocalSensorProcess({
      executablePath: 'app.exe', brokerEntryPath: 'broker.js',
      execFile: executor({ error: Object.assign(new Error('stdout maxBuffer exceeded'), { code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }) }, []),
    })
    await assert.rejects(() => oversized.capture(false), /EDR_LOCAL_SENSOR_WORKER_OUTPUT_LIMIT/)

    const brokerEntry = readFileSync(join(electronRoot, 'main', 'broker_entry.ts'), 'utf8')
    assert(brokerEntry.includes("--edr-local-snapshot-worker"), 'broker entry has no isolated snapshot worker mode')
    assert(brokerEntry.includes('captureSnapshotSync'), 'snapshot worker still uses the native AsyncWorker API')
    assert(brokerEntry.includes('writeSync(1'),
      'snapshot worker uses asynchronous multi-megabyte stdout and can hang before exit')
    assert(brokerEntry.indexOf("--edr-local-snapshot-worker") < brokerEntry.indexOf('initLogger()'),
      'snapshot worker initializes the full broker logger before mode dispatch')
    assert(/snapshotWorker[\s\S]*writeSync\(1[\s\S]*JSON\.stringify/.test(brokerEntry),
      'snapshot worker does not emit one JSON response through stdout')
    process.stdout.write('EDR local sensor process isolation tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
