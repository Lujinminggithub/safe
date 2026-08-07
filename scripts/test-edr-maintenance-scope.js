const { strict: assert } = require('assert')
const { readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const shared = readFileSync(resolve(root, 'src/kernel/common/shared_types.h'), 'utf8')
const nativeShared = readFileSync(resolve(root, 'src/native/src/dlp/ps_shared.h'), 'utf8')
const protect = readFileSync(resolve(root, 'src/kernel/core/protect.c'), 'utf8')
const device = readFileSync(resolve(root, 'src/kernel/device.c'), 'utf8')
const trustedUnlock = readFileSync(resolve(root, 'src/electron/main/modules/trusted_unlock.ts'), 'utf8')

for (const source of [shared, nativeShared]) {
  for (const token of ['PS_PROTECT_VERSION 2UL', 'PS_PROTECT_CHALLENGE_REQUEST', 'Operation;',
    'PolicyGeneration;', 'TargetDigest;', 'sizeof(PS_PROTECT_TICKET) == 88']) {
    assert(source.includes(token), `maintenance V2 ABI is missing ${token}`)
  }
}
for (const token of ['Request->Operation', 'Request->PolicyGeneration', 'Request->TargetDigest',
  'PolicyEngineGetPolicyGeneration', 'ProtectIsMaintenanceProcess(ProcessId)']) {
  assert(protect.includes(token), `maintenance scope enforcement is missing ${token}`)
}
assert(device.includes('PS_PROTECT_CHALLENGE_REQUEST request'), 'challenge IOCTL does not preserve scoped input')
assert(trustedUnlock.includes("operation: 'driver_unload' | 'product_uninstall' | 'product_repair'"),
  'Broker maintenance API accepts an unscoped unlock')
assert(trustedUnlock.includes('policyGeneration'), 'Broker maintenance ticket is not bound to policy generation')
assert(protect.includes('protectedTarget &&\n        !ProtectIsProcessProtected(sourcePid)'),
  'registered product processes cannot manage their own Electron child processes while protection is locked')
process.stdout.write('EDR maintenance scope contract passed.\n')
