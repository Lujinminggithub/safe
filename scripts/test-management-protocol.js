const { strict: assert } = require('node:assert')
const { readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const protocol = readFileSync(join(root, 'src', 'electron', 'main', 'modules', 'management_protocol.ts'), 'utf8')
for (const type of ['hello', 'heartbeat', 'policy_available', 'task_available', 'heartbeat_ack']) {
  assert(protocol.includes(`'${type}'`), `management protocol omits ${type}`)
}
assert(!protocol.includes("type: 'command'"), 'management protocol exposes arbitrary commands')
assert(protocol.includes('MAX_CONTROL_MESSAGE_BYTES'), 'control messages are not bounded')
assert(protocol.includes('parseRemoteTaskEnvelope'), 'remote tasks are not validated')
for (const forbidden of ['powershell', 'shell', 'script', 'command']) {
  assert(protocol.includes(`'${forbidden}'`), `forbidden task field is not rejected: ${forbidden}`)
}
process.stdout.write('Management protocol contract passed.\n')
