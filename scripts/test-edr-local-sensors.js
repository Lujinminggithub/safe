const { strict: assert } = require('assert')
const { existsSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-local-sensors-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_signed_baseline.ts', 'edr_local_sensors.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const runtimeSource = join(electronRoot, 'main', 'modules', 'edr_runtime.ts')
const brokerSource = join(electronRoot, 'main', 'modules', 'system_broker.ts')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR local sensor compilation failed:\n${result.stdout}${result.stderr}`)
}

async function main() {
  try {
    assert(existsSync(sources[1]), 'edr_local_sensors.ts is missing')
    compile()
    const { EdrLocalSensors } = require(compiledModule('main/modules/edr_local_sensors.ts'))
    const persistence = (serviceDigest = '1', recovery = false) => ['service', 'driver', 'autorun', 'com', 'office_addin', 'browser_extension', 'firewall_rule']
      .map((family, index) => ({ id: `${family}:item`, family, digest: (family === 'service' ? serviceDigest : String(index + 1)).repeat(64),
        ...(family === 'service' && recovery ? { recoveryBlob: Buffer.from('sealed').toString('base64'),
          aclDigest: 'f'.repeat(64), originalType: 'registry' } : {}) }))
    let savedBaseline
    const baselineStore = {
      load: () => savedBaseline,
      save: (value) => { savedBaseline = structuredClone(value); savedBaseline.items[0].encryptedBlobRef = 'blob-' + 'e'.repeat(64);
        delete savedBaseline.items[0].recoveryBlob },
      health: () => ({ state: 'active', details: 'signed baseline ready' }),
    }
    let snapshot = {
      tasks: { state: 'active', details: 'ok', items: [{ id: '\\Task', action: 'system.exe', author: 'Microsoft', principal: 'SYSTEM', trigger: 'boot', hidden: true, xmlHash: 'a'.repeat(64) }], attributions: [] },
      wmi: { state: 'active', details: 'ok', items: [] },
      accounts: { state: 'active', details: 'ok', items: [{ id: 'S-1-5-21-1', name: 'Alice', enabled: true, administrator: false, remoteDesktopUser: false, authenticationPackagesHash: 'b'.repeat(64) }] },
      persistence: { state: 'active', details: 'ok', items: persistence('1', true) },
    }
    const capabilities = []
    const sensor = new EdrLocalSensors({
      capture: async () => snapshot,
      setCapability: (...args) => capabilities.push(args),
      resolveProcessKey: (pid, timestampMs) => pid === 43 && timestampMs === 1_960 ? '43:1100' : null,
      baselineStore,
      resolvePersistenceActor: (id, family) => id === 'service:item' && family === 'service' ? '44:1200' : null,
    })
    assert.deepEqual(await sensor.poll(1_000), [], 'initial capture emitted observations instead of establishing a baseline')
    snapshot = {
      tasks: { state: 'active', details: 'ok', items: [{ id: '\\Task', action: 'sample.exe', author: 'Microsoft', principal: 'SYSTEM', trigger: 'boot', hidden: true, xmlHash: 'c'.repeat(64) }], attributions: [
        { targetId: '\\Task', operation: 'changed', provider: 'task_scheduler', eventRecordId: '101', eventTimestampMs: 1_950,
          actorProcessId: 42, actorCreateTimeMs: 1_000, actorUserSid: 'S-1-5-21-1' },
      ] },
      wmi: { state: 'active', details: 'ok', items: [{ id: 'binding:1', filterId: 'filter:1', consumerId: 'consumer:1', bindingId: 'binding:1', query: 'SELECT * FROM Win32_ProcessStartTrace' }], attributions: [
        { targetId: 'SELECT * FROM Win32_ProcessStartTrace', operation: 'created', provider: 'wmi_activity', eventRecordId: '202', eventTimestampMs: 1_960,
          actorProcessId: 43, actorCreateTimeMs: 1_990, actorUserSid: 'S-1-5-21-2' },
      ] },
      accounts: { state: 'active', details: 'ok', items: [] },
      persistence: { state: 'active', details: 'ok', items: persistence('a') },
    }
    const observations = await sensor.poll(2_000)
    assert.deepEqual(observations.map((item) => `${item.type}:${item.action}`).sort(), ['account_change:removed', 'persistence_drift:changed', 'task_change:changed', 'wmi_activity:created'])
    assert(observations.every((item) => item.schemaVersion === 1))
    assert.deepEqual(observations.map((item) => item.timestampMs).sort(), [1_950, 1_960, 2_000, 2_000])
    assert(observations.every((item) => Number(item.details.sequence) > 0), 'observations omitted local sensor sequence')
    const taskObservation = observations.find((item) => item.type === 'task_change')
    const wmiObservation = observations.find((item) => item.type === 'wmi_activity')
    const driftObservation = observations.find((item) => item.type === 'persistence_drift')
    assert.equal(taskObservation.processKey, '42:1000', 'task actor instance was not bound to PID and creation time')
    assert.equal(taskObservation.details.actorAttributionReliable, true)
    assert.equal(taskObservation.details.eventRecordId, '101')
    assert.equal(wmiObservation.processKey, '43:1100', 'WMI reused PID was not bound to the historical process instance')
    assert.equal(wmiObservation.details.bindingId, 'binding:1', 'WMI 5860 attribution did not reach the complete binding observation')
    assert.equal(driftObservation.processKey, '44:1200', 'persistence drift actor was not bound to the registry event actor')
    assert.equal(driftObservation.details.actorAttributionReliable, true)
    assert.equal(driftObservation.details.encryptedBlobRef, 'blob-' + 'e'.repeat(64))
    assert.equal(driftObservation.details.rollbackSupported, true)
    assert.equal(savedBaseline.items.find((item) => item.family === 'service').digest, '1'.repeat(64),
      'detected drift was silently promoted into the signed baseline')
    snapshot.persistence = { state: 'active', details: 'ok', items: persistence('1').map((item) =>
      item.family === 'service' ? { ...item, aclDigest: 'e'.repeat(64) } : item) }
    const aclOnly = await sensor.poll(2_100)
    assert(aclOnly.some((item) => item.type === 'persistence_drift' && item.target === 'service:item' &&
      item.details.driftKind === 'acl'), 'ACL-only persistence drift was not detected')
    snapshot = {
      tasks: { state: 'degraded', details: 'access denied', items: [] },
      wmi: { state: 'active', details: 'ok', items: snapshot.wmi.items },
      accounts: { state: 'unsupported', details: 'API unavailable', items: [] },
      persistence: { state: 'degraded', details: 'registry unavailable', items: [] },
    }
    await sensor.poll(3_000)
    assert(capabilities.some(([id, state]) => id === 'scheduled_task_sensor' && state === 'degraded'))
    assert(capabilities.some(([id, state]) => id === 'wmi_sensor' && state === 'active'))
    assert(capabilities.some(([id, state]) => id === 'account_sensor' && state === 'unsupported'))
    snapshot = {
      tasks: { state: 'active', details: 'ok', items: [{ id: '\\Task', action: 'other.exe', author: '', principal: 'SYSTEM', trigger: 'boot', hidden: true, xmlHash: 'd'.repeat(64) }], attributions: [
        { targetId: '\\Task', operation: 'changed', provider: 'task_scheduler', eventRecordId: '99', eventTimestampMs: 1,
          actorProcessId: 99, actorCreateTimeMs: 500, actorUserSid: 'S-1-5-21-9' },
      ] },
      wmi: { state: 'active', details: 'ok', items: [] },
      accounts: { state: 'unsupported', details: 'API unavailable', items: [] },
      persistence: { state: 'active', details: 'ok', items: persistence('a') },
    }
    const stale = await sensor.poll(200_000)
    assert.equal(stale.find((item) => item.type === 'task_change').processKey, undefined,
      'stale event-log attribution was trusted as the task actor')
    const restarted = new EdrLocalSensors({
      capture: async () => snapshot,
      setCapability: (...args) => capabilities.push(args),
      baselineStore,
      resolvePersistenceActor: () => null,
    })
    const afterRestart = await restarted.poll(201_000)
    assert(afterRestart.some((item) => item.type === 'persistence_drift' && item.details.actorAttributionReliable === false),
      'cross-restart signed baseline did not detect persistent drift')
    const failed = new EdrLocalSensors({ capture: async () => { throw new Error('provider failed') }, setCapability: (...args) => capabilities.push(args) })
    assert.deepEqual(await failed.poll(4_000), [])
    assert(capabilities.some(([id, state, details]) => id === 'local_persistence_sensors' && state === 'degraded' && details.includes('provider failed')))
    const runtimeText = require('fs').readFileSync(runtimeSource, 'utf8')
    const sensorText = require('fs').readFileSync(sources[2], 'utf8')
    const brokerText = require('fs').readFileSync(brokerSource, 'utf8')
    assert(runtimeText.includes('ingestLocalObservation'), 'runtime does not accept local sensor observations')
    assert(brokerText.includes('edrLocalSensors.start'), 'broker does not start local sensors')
    assert(brokerText.includes('edrLocalSensors?.stop'), 'broker does not stop local sensors')
    assert(brokerText.includes("from './edr_local_sensor_process'"),
      'packaged broker does not import the isolated local sensor process')
    assert(brokerText.includes('new EdrLocalSensorProcess'),
      'packaged broker still captures local sensor snapshots in the service process')
    assert(/packaged[\s\S]*localSensorProcess[\s\S]*capture/.test(brokerText),
      'packaged broker does not route snapshots through the isolated worker')
    assert(brokerText.includes("join(runtimeResourcesPath(), 'broker-runtime', 'broker_entry.js')"),
      'local sensor worker entry is not bound to the trusted packaged resource path')
    assert(brokerText.includes('Signed baseline initialization failed without stopping the broker'),
      'corrupt DPAPI baseline material can still prevent broker startup')
    assert(sensorText.includes('MAX_PERSISTENCE_ITEMS = 65_536'),
      'TypeScript baseline ingestion still truncates the native persistence inventory at 4096 items')
    process.stdout.write('EDR local sensor tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
