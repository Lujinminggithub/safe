const { strict: assert } = require('assert')
const { readFileSync, rmSync, writeFileSync, mkdirSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const typesPath = join(electronRoot, 'main', 'modules', 'edr_types.ts')
const source = readFileSync(typesPath, 'utf8')
for (const token of [
  'EDR_RESPONSE_ACTIONS', 'EDR_RESPONSE_STATES', 'EdrIncident', 'EdrResponseRequest',
  'EdrResponseRecord', 'EdrRecoveryRecord', 'EdrCheckpoint',
]) assert(source.includes(token), `EDR response contract is missing ${token}`)

const outputRoot = join(electronRoot, '.edr-response-contract-test-build')
const fixturePath = join(outputRoot, 'fixture.ts')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
try {
  rmSync(outputRoot, { recursive: true, force: true })
  mkdirSync(outputRoot, { recursive: true })
  writeFileSync(fixturePath, `
import { EDR_RESPONSE_ACTIONS, EDR_RESPONSE_STATES, type EdrIncident, type EdrResponseRecord } from '../main/modules/edr_types'
const incident: EdrIncident = {
  schemaVersion: 1, id: 'incident-1', severity: 'critical', status: 'open', ruleIds: ['EDR-CRED-001'],
  findingIds: ['finding-1'], processKeys: ['42:1000'], firstSeenMs: 1, lastSeenMs: 2,
  responseIds: [], summary: 'credential access', evidence: { count: 1 },
}
const response: EdrResponseRecord = {
  schemaVersion: 1, responseId: 'response-1', incidentId: incident.id, findingId: 'finding-1',
  action: EDR_RESPONSE_ACTIONS[0], state: EDR_RESPONSE_STATES[0], policyGeneration: 1,
  requestedAtMs: 1, updatedAtMs: 1, attempts: 0, errorCode: '', target: { pid: 42 }, result: {},
}
void response
`, 'utf8')
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--noEmit', fixturePath],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR response contract compilation failed:\n${result.stdout}${result.stderr}`)
  assert(!/password|accessToken|scriptBody|registryValueData/i.test(source), 'response contract exposes prohibited sensitive fields')
  process.stdout.write('EDR response schema contract passed.\n')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
}
