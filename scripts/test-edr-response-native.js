const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { join, resolve } = require('path')

const root = resolve(__dirname, '..')
const header = join(root, 'src', 'native', 'src', 'edr', 'response_executor.h')
const source = join(root, 'src', 'native', 'src', 'edr', 'response_executor.cpp')
const binding = join(root, 'src', 'native', 'binding.gyp')
const entry = join(root, 'src', 'native', 'src', 'native_entry.cpp')
const loader = join(root, 'src', 'electron', 'main', 'modules', 'native_loader.ts')

assert(existsSync(header), 'native response executor header is missing')
assert(existsSync(source), 'native response executor source is missing')
const text = readFileSync(source, 'utf8')
assert(text.includes('Napi::AsyncWorker'), 'process response runs on the Node main thread')
assert(text.includes('GetProcessTimes'), 'process creation time is not revalidated')
assert(text.includes('GetCurrentProcessId'), 'current process self-protection is missing')
assert(text.includes('kMaxTargets = 256'), 'target count is not bounded')
assert(text.includes('kMaxDeadlineMs = 10000'), 'response deadline is not bounded')
assert(text.includes('SuspendThread') && text.includes('ResumeThread'), 'transactional thread suspension is missing')
assert(text.includes('TerminateProcess'), 'guarded termination is missing')
assert(text.includes('QueryFullProcessImageNameW'), 'PersonalSafer process self-protection is missing')
for (const token of ['rollbackPersistence', 'CryptUnprotectData', 'RegSetValueExW', 'RegSetKeySecurity',
  'AllowedPersistencePath', 'EDR_PERSISTENCE_POST_VERIFY_FAILED']) {
  assert(text.includes(token), `native persistence rollback is missing ${token}`)
}
assert(text.includes('RegOpenKeyExW(HKEY_LOCAL_MACHINE'), 'rollback may recreate a deleted persistence key from a partial snapshot')
assert(!text.includes('RegCreateKeyExW(HKEY_LOCAL_MACHINE'), 'rollback silently recreates a partial persistence key')
assert(readFileSync(binding, 'utf8').includes('src/edr/response_executor.cpp'), 'response executor is absent from native build')
assert(readFileSync(entry, 'utf8').includes('InitEdrResponseExecutorAddon'), 'response executor is absent from addon registry')
const loaderText = readFileSync(loader, 'utf8')
assert(loaderText.includes('executeProcessAction'), 'Electron native contract does not expose process response')
const channel = readFileSync(join(root, 'src', 'native', 'src', 'edr', 'response_channel.cpp'), 'utf8')
for (const token of ['setProcessContainment', 'getProcessContainment',
  'IOCTL_PS_EDR_SET_PROCESS_CONTAINMENT', 'PS_EDR_PROCESS_CONTAINMENT_CONFIG']) {
  assert(channel.includes(token), `native process containment is missing ${token}`)
}

async function main() {
  const addonPath = join(root, 'src', 'native', 'build', 'Release', 'personal_safer.node')
  if (existsSync(addonPath)) {
    const addon = require(addonPath)
    const execute = addon.edr?.response_executor?.executeProcessAction
    assert.equal(typeof execute, 'function', 'built addon is stale')
    assert.equal(typeof addon.edr?.response_executor?.rollbackPersistence, 'function',
      'built addon is stale: persistence rollback export is missing')
    await assert.rejects(() => addon.edr.response_executor.rollbackPersistence({ encryptedBlob: Buffer.from('invalid') }),
      /EDR_PERSISTENCE_BLOB_INVALID/)
    const self = addon.edr.process_sensor.enumerateProcesses().find((item) => item.pid === process.pid)
    assert(self?.createTimeMs > 0, 'current process identity was unavailable for self-protection smoke')
    const protectedResult = await execute({ action: 'terminate', targets: [{ pid: process.pid, createTimeMs: self.createTimeMs }], deadlineMs: 1000 })
    assert.equal(protectedResult.success, false)
    assert.equal(protectedResult.results[0].matched, false)
    assert.equal(protectedResult.results[0].win32Error, 5)
    const missing = await execute({ action: 'terminate', targets: [{ pid: 0xffffffff - 1, createTimeMs: 1 }], deadlineMs: 1000 })
    assert.equal(missing.success, false)
    assert.equal(missing.results[0].matched, false)
  }
  process.stdout.write('EDR native response contract passed.\n')
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
