const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const headerPath = resolve(root, 'src/shared/edr_protocol.h')

assert(existsSync(headerPath), 'shared EDR V2 protocol header is missing')

const header = readFileSync(headerPath, 'utf8')
for (const token of [
  '#define PS_EDR_PROTOCOL_MAGIC 0x32524445UL',
  '#define PS_EDR_PROTOCOL_MAJOR 2',
  '#define PS_EDR_EVENT_HEADER_SIZE 80',
  '#define PS_EDR_RECORD_HEADER_SIZE 8',
  '#define PS_EDR_MAX_PAYLOAD_SIZE 1536',
  '#define PS_EDR_BATCH_MAX 16',
  'typedef struct _PS_EDR_EVENT_HEADER',
  'typedef struct _PS_EDR_EVENT_BATCH',
]) {
  assert(header.includes(token), `EDR V2 ABI is missing ${token}`)
}

const kernelProject = readFileSync(resolve(root, 'src/kernel/PersonalSafer.vcxproj'), 'utf8')
const nativeProject = readFileSync(resolve(root, 'src/native/binding.gyp'), 'utf8')
assert(kernelProject.includes('..\\shared'), 'kernel project does not include src/shared')
assert(nativeProject.includes('../shared'), 'native project does not include src/shared')

const queueHeaderPath = resolve(root, 'src/kernel/edr/edr_event_queue.h')
const queueSourcePath = resolve(root, 'src/kernel/edr/edr_event_queue.c')
assert(existsSync(queueHeaderPath), 'EDR event queue header is missing')
assert(existsSync(queueSourcePath), 'EDR event queue source is missing')
const queueHeader = readFileSync(queueHeaderPath, 'utf8')
const queueSource = readFileSync(queueSourcePath, 'utf8')
for (const token of [
  'EDR_CRITICAL_QUEUE_CAPACITY 128',
  'EDR_NORMAL_QUEUE_CAPACITY 512',
  'EdrEventQueueEnqueue',
  'EdrEventQueueDequeueBatch',
  'EdrEventQueueGetStats',
]) {
  assert(queueHeader.includes(token), `EDR queue contract is missing ${token}`)
}
assert(queueSource.includes('NonPagedPoolNx'), 'EDR queues must use nonpaged memory')
assert(queueSource.includes('InterlockedIncrement64'), 'EDR sequence must use an atomic 64-bit increment')

const kernelIoctls = readFileSync(resolve(root, 'src/kernel/ioctls.h'), 'utf8')
const userIoctls = readFileSync(resolve(root, 'src/native/src/dlp/ps_shared.h'), 'utf8')
const deviceSource = readFileSync(resolve(root, 'src/kernel/device.c'), 'utf8')
for (const token of ['IOCTL_PS_EDR_EVENT_BATCH', 'IOCTL_PS_EDR_QUEUE_STATS']) {
  assert(kernelIoctls.includes(token), `kernel IOCTL contract is missing ${token}`)
  assert(userIoctls.includes(token), `user-mode IOCTL mirror is missing ${token}`)
  assert(deviceSource.includes(`case ${token}:`), `device dispatch is missing ${token}`)
}
assert(kernelIoctls.includes('PS_IOCTL_READ(0x817)'), 'EDR event IOCTL must remain read-only')
assert(kernelIoctls.includes('PS_IOCTL_READ(0x818)'), 'EDR stats IOCTL must remain read-only')

process.stdout.write('EDR V2 protocol contract passed.\n')
