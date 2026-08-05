const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { join, resolve } = require('path')

const root = resolve(__dirname, '..')
const bindingPath = join(root, 'src', 'native', 'binding.gyp')
const entryPath = join(root, 'src', 'native', 'src', 'native_entry.cpp')
const sensorPath = join(root, 'src', 'native', 'src', 'edr', 'process_sensor.cpp')
const loaderPath = join(root, 'src', 'electron', 'main', 'modules', 'native_loader.ts')

function main() {
  assert(existsSync(sensorPath), 'native EDR process sensor source is missing')
  const binding = readFileSync(bindingPath, 'utf8')
  const entry = readFileSync(entryPath, 'utf8')
  const loader = readFileSync(loaderPath, 'utf8')
  assert(binding.includes('src/edr/process_sensor.cpp'), 'process sensor is not compiled by binding.gyp')
  assert(entry.includes('InitEdrAddon'), 'native EDR namespace is not registered')
  assert(entry.includes('process_sensor'), 'native EDR process_sensor object is not exported')
  assert(loader.includes('enumerateProcesses'), 'NativeAddon type does not expose enumerateProcesses')

  const candidates = [
    join(root, 'src', 'native', 'build', 'Release', 'personal_safer.node'),
    join(root, 'src', 'native', 'build', 'Debug', 'personal_safer.node'),
  ]
  const addonPath = candidates.find(existsSync)
  if (addonPath) {
    const addon = require(addonPath)
    assert.equal(typeof addon.edr?.process_sensor?.enumerateProcesses, 'function', 'built addon is stale: EDR process API is missing')
    const processes = addon.edr.process_sensor.enumerateProcesses()
    assert(Array.isArray(processes) && processes.length > 0, 'process enumeration returned no processes')
    assert(processes.some((item) => item.pid === process.pid), 'process enumeration omitted the current process')
    const current = processes.find((item) => item.pid === process.pid)
    assert(current.createTimeMs > 0, 'current process has no stable creation time')
    const identity = addon.dlp.identity_resolver.resolveProcess(process.pid, current.createTimeMs)
    assert.equal(identity.available, true, 'identity resolver rejected the matching process instance')
    assert.equal(identity.createTimeMs, current.createTimeMs, 'identity resolver returned a different process instance')
    assert.equal(addon.dlp.identity_resolver.resolveProcess(process.pid, current.createTimeMs - 1).available, false, 'identity resolver accepted a reused process identity')
    for (const item of processes) {
      assert(Number.isInteger(item.pid) && item.pid > 0, 'invalid process PID')
      assert(Number.isFinite(item.createTimeMs) && item.createTimeMs >= 0, 'invalid process creation time')
      assert.equal(typeof item.processName, 'string')
    }
  }

  process.stdout.write(`EDR process sensor contract passed${addonPath ? ' with native smoke test' : ' (native binary not present)'}.\n`)
}

main()
