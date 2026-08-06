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

process.stdout.write('EDR V2 protocol contract passed.\n')
