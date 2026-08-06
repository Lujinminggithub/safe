const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { join, resolve } = require('path')

const root = resolve(__dirname, '..')
const sourcePath = join(root, 'src/native/src/edr/local_sensor.cpp')
assert(existsSync(sourcePath), 'native EDR local sensor source is missing')
const source = readFileSync(sourcePath, 'utf8')
const entry = readFileSync(join(root, 'src/native/src/native_entry.cpp'), 'utf8')
const binding = readFileSync(join(root, 'src/native/binding.gyp'), 'utf8')
for (const token of ['ITaskService', 'IWbemLocator', 'NetUserEnum', 'captureSnapshot',
  'FROM __EventFilter', 'FROM __EventConsumer', 'FROM __FilterToConsumerBinding']) {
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
    const snapshot = await addon.edr.local_sensor.captureSnapshot()
    for (const section of ['tasks', 'wmi', 'accounts']) {
      assert(['active', 'degraded', 'unsupported'].includes(snapshot[section]?.state), `${section} state is invalid`)
      assert.equal(typeof snapshot[section]?.details, 'string', `${section} details are missing`)
      assert(Array.isArray(snapshot[section]?.items), `${section} items are missing`)
    }
    assert.equal(snapshot.accounts.state, 'active', `account inventory failed: ${snapshot.accounts.details}`)
  }
  process.stdout.write(`EDR native local sensor contract passed${addonPath ? ' with live snapshot' : ''}.\n`)
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
