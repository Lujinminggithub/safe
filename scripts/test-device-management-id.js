const assert = require('node:assert/strict')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { buildSync } = require('../src/electron/node_modules/esbuild')

const root = resolve(__dirname, '..')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-device-id-'))

try {
  const outfile = join(outputRoot, 'device-id.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/device_management_id.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  assert.equal(typeof api.deriveDeviceManagementId, 'function')
  assert.equal(typeof api.loadOrCreateDeviceManagementId, 'function')

  const identity = {
    tenantId: 'tenant-a',
    smbiosUuid: '550E8400-E29B-41D4-A716-446655440000',
    adapters: [
      { name: 'Ethernet', mac: '00-1B-44-11-3A-B7', internal: false },
      { name: 'Wi-Fi', mac: '3C:52:82:AA:10:01', internal: false },
      { name: 'Hyper-V Virtual Ethernet', mac: '00:15:5D:11:22:33', internal: false },
      { name: 'Loopback', mac: '00:00:00:00:00:00', internal: true },
    ],
  }
  const expected = api.deriveDeviceManagementId(identity)
  assert.match(expected, /^[A-Za-z0-9_-]{43}$/)
  assert.equal(api.deriveDeviceManagementId({ ...identity, adapters: [...identity.adapters].reverse() }), expected)
  assert.equal(api.deriveDeviceManagementId({ ...identity, adapters: [identity.adapters[0], identity.adapters[1]] }), expected)
  assert.notEqual(api.deriveDeviceManagementId({ ...identity, tenantId: 'tenant-b' }), expected)
  assert.notEqual(api.deriveDeviceManagementId({ ...identity,
    smbiosUuid: '6ba7b810-9dad-41d1-80b4-00c04fd430c8' }), expected)
  assert.throws(() => api.deriveDeviceManagementId({ ...identity, adapters: identity.adapters.slice(2) }),
    /DEVICE_MANAGEMENT_MAC_REQUIRED/)
  assert.throws(() => api.deriveDeviceManagementId({ ...identity, smbiosUuid: '00000000-0000-0000-0000-000000000000' }),
    /DEVICE_MANAGEMENT_SMBIOS_UUID_INVALID/)

  const memory = new Map()
  const storage = {
    read: (path) => memory.has(path) ? memory.get(path) : null,
    write: (path, value) => memory.set(path, value),
  }
  const path = join(outputRoot, 'device-management-id.json')
  const first = api.loadOrCreateDeviceManagementId(path, identity, storage)
  const changedHardware = { ...identity, adapters: [{ name: 'Ethernet 2', mac: 'A0:B1:C2:D3:E4:F5', internal: false }] }
  assert.equal(api.loadOrCreateDeviceManagementId(path, changedHardware, storage), first)
  assert.throws(() => api.loadOrCreateDeviceManagementId(path, identity, {
    read: () => '{"version":1,"deviceId":"tampered"}', write: storage.write,
  }), /DEVICE_MANAGEMENT_ID_STATE_INVALID/)
  process.stdout.write('Device management ID contract passed.\n')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
}
