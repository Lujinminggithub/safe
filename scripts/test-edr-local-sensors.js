const { strict: assert } = require('assert')
const { existsSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-local-sensors-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_local_sensors.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const runtimeSource = join(electronRoot, 'main', 'modules', 'edr_runtime.ts')
const brokerSource = join(electronRoot, 'main', 'modules', 'system_broker.ts')

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR local sensor compilation failed:\n${result.stdout}${result.stderr}`)
}

async function main() {
  try {
    assert(existsSync(sources[1]), 'edr_local_sensors.ts is missing')
    compile()
    const { EdrLocalSensors } = require(join(outputRoot, 'edr_local_sensors.js'))
    let snapshot = {
      tasks: { state: 'active', details: 'ok', items: [{ id: '\\Task', action: 'system.exe', author: 'Microsoft', principal: 'SYSTEM', trigger: 'boot', hidden: true, xmlHash: 'a'.repeat(64) }] },
      wmi: { state: 'active', details: 'ok', items: [] },
      accounts: { state: 'active', details: 'ok', items: [{ id: 'S-1-5-21-1', name: 'Alice', enabled: true, administrator: false, remoteDesktopUser: false, authenticationPackagesHash: 'b'.repeat(64) }] },
    }
    const capabilities = []
    const sensor = new EdrLocalSensors({ capture: async () => snapshot, setCapability: (...args) => capabilities.push(args) })
    assert.deepEqual(await sensor.poll(1_000), [], 'initial capture emitted observations instead of establishing a baseline')
    snapshot = {
      tasks: { state: 'active', details: 'ok', items: [{ id: '\\Task', action: 'sample.exe', author: 'Microsoft', principal: 'SYSTEM', trigger: 'boot', hidden: true, xmlHash: 'c'.repeat(64) }] },
      wmi: { state: 'active', details: 'ok', items: [{ id: 'binding:1', filterId: 'filter:1', consumerId: 'consumer:1', bindingId: 'binding:1' }] },
      accounts: { state: 'active', details: 'ok', items: [] },
    }
    const observations = await sensor.poll(2_000)
    assert.deepEqual(observations.map((item) => `${item.type}:${item.action}`).sort(), ['account_change:removed', 'task_change:changed', 'wmi_activity:created'])
    assert(observations.every((item) => item.schemaVersion === 1 && item.timestampMs === 2_000))
    assert(observations.every((item) => Number(item.details.sequence) > 0), 'observations omitted local sensor sequence')
    snapshot = {
      tasks: { state: 'degraded', details: 'access denied', items: [] },
      wmi: { state: 'active', details: 'ok', items: snapshot.wmi.items },
      accounts: { state: 'unsupported', details: 'API unavailable', items: [] },
    }
    await sensor.poll(3_000)
    assert(capabilities.some(([id, state]) => id === 'scheduled_task_sensor' && state === 'degraded'))
    assert(capabilities.some(([id, state]) => id === 'wmi_sensor' && state === 'active'))
    assert(capabilities.some(([id, state]) => id === 'account_sensor' && state === 'unsupported'))
    const failed = new EdrLocalSensors({ capture: async () => { throw new Error('provider failed') }, setCapability: (...args) => capabilities.push(args) })
    assert.deepEqual(await failed.poll(4_000), [])
    assert(capabilities.some(([id, state, details]) => id === 'local_persistence_sensors' && state === 'degraded' && details.includes('provider failed')))
    const runtimeText = require('fs').readFileSync(runtimeSource, 'utf8')
    const brokerText = require('fs').readFileSync(brokerSource, 'utf8')
    assert(runtimeText.includes('ingestLocalObservation'), 'runtime does not accept local sensor observations')
    assert(brokerText.includes('edrLocalSensors.start'), 'broker does not start local sensors')
    assert(brokerText.includes('edrLocalSensors?.stop'), 'broker does not stop local sensors')
    process.stdout.write('EDR local sensor tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
