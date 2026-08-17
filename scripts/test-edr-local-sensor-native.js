const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { join, resolve } = require('path')

const root = resolve(__dirname, '..')
const sourcePath = join(root, 'src/native/src/edr/local_sensor.cpp')
assert(existsSync(sourcePath), 'native EDR local sensor source is missing')
const source = readFileSync(sourcePath, 'utf8')
const entry = readFileSync(join(root, 'src/native/src/native_entry.cpp'), 'utf8')
const binding = readFileSync(join(root, 'src/native/binding.gyp'), 'utf8')
for (const token of ['ITaskService', 'IWbemLocator', 'NetUserEnum', 'captureSnapshot', 'captureSnapshotSync',
  'FROM __EventFilter', 'FROM __EventConsumer', 'FROM __FilterToConsumerBinding',
  'EvtQuery', 'EvtCreateRenderContext', 'actorCreateTimeMs', 'attributions',
  '4698', '4699', '4702', 'Security', '5860', 'NotificationQuery',
  'CryptProtectData', 'CRYPTPROTECT_LOCAL_MACHINE', 'CryptUnprotectData',
  'browser_extension', 'office_addin', 'firewall_rule', 'kMaxPersistenceItems', 'truncated']) {
  assert(source.includes(token), `native local sensor contract is missing ${token}`)
}
assert(entry.includes('InitEdrLocalSensorAddon'), 'native entry does not register the local sensor')
assert(binding.includes('src/edr/local_sensor.cpp'), 'binding.gyp does not compile the local sensor')

async function main() {
  const addonPath = [
    join(root, 'src/native/build/Release/personal_safer.node'),
    join(root, 'src/native/build/Debug/personal_safer.node'),
  ].find(existsSync)
  if (addonPath) {
    const addon = require(addonPath)
    assert.equal(typeof addon.edr?.local_sensor?.captureSnapshot, 'function', 'built addon is stale: local sensor export is missing')
    assert.equal(typeof addon.edr?.local_sensor?.captureSnapshotSync, 'function',
      'built addon is stale: synchronous isolated-worker snapshot export is missing')
    assert.equal(typeof addon.edr?.local_sensor?.sealBaselineKey, 'function', 'DPAPI baseline key sealer is missing')
    assert.equal(typeof addon.edr?.local_sensor?.unsealBaselineKey, 'function', 'DPAPI baseline key unsealer is missing')
    const key = Buffer.from('local-system-baseline-test-key')
    const sealed = addon.edr.local_sensor.sealBaselineKey(key)
    assert(Buffer.isBuffer(sealed) && sealed.length > key.length, 'DPAPI did not produce a protected blob')
    assert.deepEqual(addon.edr.local_sensor.unsealBaselineKey(sealed), key, 'DPAPI key roundtrip failed')
    const snapshot = await addon.edr.local_sensor.captureSnapshot()
    for (const section of ['tasks', 'wmi', 'accounts']) {
      assert(['active', 'degraded', 'unsupported'].includes(snapshot[section]?.state), `${section} state is invalid`)
      assert.equal(typeof snapshot[section]?.details, 'string', `${section} details are missing`)
      assert(Array.isArray(snapshot[section]?.items), `${section} items are missing`)
      if (section === 'tasks' || section === 'wmi') {
        assert(Array.isArray(snapshot[section]?.attributions), `${section} attributions are missing`)
      }
    }
    assert.equal(snapshot.persistence?.state, 'active', `persistence inventory failed: ${snapshot.persistence?.details}`)
    assert(Array.isArray(snapshot.persistence?.items), 'persistence inventory items are missing')
    const families = new Set(snapshot.persistence.items.map((item) => item.family))
    for (const family of ['service', 'driver', 'autorun', 'com', 'office_addin', 'browser_extension', 'firewall_rule']) {
      assert(families.has(family), `persistence inventory is missing ${family}`)
    }
    for (const item of snapshot.persistence.items) {
      assert.equal(typeof item.id, 'string')
      assert(/^[a-f0-9]{64}$/.test(item.digest), `invalid persistence digest for ${item.id}`)
    }
    assert(snapshot.persistence.items.some((item) => typeof item.recoveryBlob === 'string' && item.recoveryBlob.length > 0),
      'initial persistence inventory did not capture DPAPI recovery material')
    const lightweight = await addon.edr.local_sensor.captureSnapshot({ includeRecoveryBlobs: false })
    assert(lightweight.persistence.items.every((item) => item.recoveryBlob === undefined),
      'steady-state persistence polling still generated recovery blobs')
    assert(lightweight.persistence.items.some((item) => !item.id.endsWith(':__family__') && /^[a-f0-9]{64}$/.test(item.aclDigest)),
      'steady-state persistence polling omitted ACL digests')
    const synchronous = addon.edr.local_sensor.captureSnapshotSync({ includeRecoveryBlobs: false })
    for (const section of ['tasks', 'wmi', 'accounts', 'persistence']) {
      assert(['active', 'degraded', 'unsupported'].includes(synchronous[section]?.state),
        `synchronous ${section} state is invalid`)
      assert(Array.isArray(synchronous[section]?.items), `synchronous ${section} items are missing`)
    }
    assert(synchronous.persistence.items.every((item) => item.recoveryBlob === undefined),
      'synchronous steady-state snapshot generated recovery blobs')
    assert.equal(snapshot.accounts.state, 'active', `account inventory failed: ${snapshot.accounts.details}`)
  }
  process.stdout.write(`EDR native local sensor contract passed${addonPath ? ' with live snapshot' : ''}.\n`)
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
