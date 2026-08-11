import assert from 'node:assert/strict'
import { hkdfSync } from 'node:crypto'
import test from 'node:test'

import { deriveUninstallCodeHmacKey } from '../src/uninstall/uninstall_code_key.ts'

test('derives a tenant and context separated uninstall HMAC key from the master key', () => {
  const masterKey = Buffer.alloc(32, 0x42)
  const tenantOne = deriveUninstallCodeHmacKey(masterKey, 'tenant-1')
  const tenantTwo = deriveUninstallCodeHmacKey(masterKey, 'tenant-2')
  const otherContext = Buffer.from(hkdfSync('sha256', masterKey,
    Buffer.from('personalsafer:tenant:tenant-1', 'utf8'), Buffer.from('personalsafer:other-purpose:v1', 'utf8'), 32))

  assert.equal(tenantOne.length, 32)
  assert.notDeepEqual(tenantOne, masterKey)
  assert.notDeepEqual(tenantOne, tenantTwo)
  assert.notDeepEqual(tenantOne, otherContext)
  assert.deepEqual(tenantOne, deriveUninstallCodeHmacKey(masterKey, 'tenant-1'))
})

test('rejects weak key material and invalid tenant identifiers', () => {
  assert.throws(() => deriveUninstallCodeHmacKey(Buffer.alloc(31), 'tenant-1'), /UNINSTALL_CODE_MASTER_KEY_INVALID/)
  assert.throws(() => deriveUninstallCodeHmacKey(Buffer.alloc(32), '../tenant'), /UNINSTALL_TENANT_ID_INVALID/)
})
