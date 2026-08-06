const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const shared = readFileSync(resolve(root, 'src/shared/edr_protocol.h'), 'utf8')
for (const token of [
  '#define PS_EDR_ISOLATION_PROTOCOL_VERSION 1',
  '#define PS_EDR_MAX_MANAGEMENT_ENDPOINTS 64',
  'typedef struct _PS_EDR_ISOLATION_CONFIG',
  'typedef struct _PS_EDR_ISOLATION_STATUS',
]) assert(shared.includes(token), `isolation ABI is missing ${token}`)

const ioctls = readFileSync(resolve(root, 'src/kernel/ioctls.h'), 'utf8')
assert(ioctls.includes('PS_IOCTL_CONTROL(0x819)'), 'isolation set IOCTL is not write-only 0x819')
assert(ioctls.includes('PS_IOCTL_READ(0x81A)'), 'isolation query IOCTL is not read-only 0x81A')

const headerPath = resolve(root, 'src/kernel/edr/edr_response.h')
const sourcePath = resolve(root, 'src/kernel/edr/edr_response.c')
assert(existsSync(headerPath) && existsSync(sourcePath), 'kernel response module is missing')
const source = readFileSync(sourcePath, 'utf8')
assert(source.includes('InterlockedExchange'), 'isolation snapshot generation is not atomically switched')
assert(source.includes('PS_EDR_MAX_MANAGEMENT_ENDPOINTS'), 'management endpoints are not bounded')
assert(source.includes('STATUS_REVISION_MISMATCH'), 'protocol version mismatch is not rejected')
assert(source.includes('STATUS_REVISION_MISMATCH') && source.includes('Generation'), 'generation rollback is not rejected')
assert(source.includes('EdrEventQueueEnqueue') && source.includes('PsEdrPriorityCritical'), 'isolation decisions are not critical EDR events')

const ale = readFileSync(resolve(root, 'src/kernel/network/ale_auth.c'), 'utf8')
const classifyV4 = ale.indexOf('ClassifyConnectionV4(')
const isolationIndex = ale.indexOf('EdrIsolationShouldBlockV4', classifyV4)
assert(isolationIndex >= 0 && isolationIndex < ale.indexOf('TryClassifyFtpDataChannelV4', isolationIndex), 'V4 isolation does not precede ordinary policy')
assert(ale.includes('EdrIsolationShouldBlockV6'), 'V6 isolation is not enforced')
assert((ale.match(/EdrIsolationShouldBlockV[46]/g) || []).length >= 2, 'ALE connect/recv-accept paths do not share isolation enforcement')

const device = readFileSync(resolve(root, 'src/kernel/device.c'), 'utf8')
assert(device.includes('case IOCTL_PS_EDR_SET_ISOLATION:'))
assert(device.includes('case IOCTL_PS_EDR_QUERY_ISOLATION:'))
const project = readFileSync(resolve(root, 'src/kernel/PersonalSafer.vcxproj'), 'utf8')
assert(project.includes('edr\\edr_response.c') && project.includes('edr\\edr_response.h'))

const nativeSource = resolve(root, 'src/native/src/edr/response_channel.cpp')
assert(existsSync(nativeSource), 'native isolation response channel is missing')
assert(readFileSync(nativeSource, 'utf8').includes('setNetworkIsolation'))
assert(readFileSync(resolve(root, 'src/electron/main/modules/native_loader.ts'), 'utf8').includes('setNetworkIsolation'))

const addonPath = resolve(root, 'src/native/build/Release/personal_safer.node')
if (existsSync(addonPath)) {
  const addon = require(addonPath)
  assert.equal(typeof addon.edr?.response_channel?.setNetworkIsolation, 'function', 'built addon isolation setter is stale')
  assert.equal(typeof addon.edr?.response_channel?.getNetworkIsolation, 'function', 'built addon isolation query is stale')
}

process.stdout.write('EDR network isolation contract passed.\n')
