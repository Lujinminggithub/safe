const { strict: assert } = require('assert')
const { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-incident-store-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_incident_store.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR incident store compilation failed:\n${result.stdout}${result.stderr}`)
}

function finding(id, timestampMs, processKey = '42:1000', severity = 'high', target = 'C:\\Data\\one.bin') {
  return {
    id, schemaVersion: 1, ruleId: 'EDR-TEST-001', ruleName: 'Test rule', severity,
    mode: 'audit', response: 'alert', timestampMs, processKey, pid: 42,
    processName: 'sample.exe', target, summary: `test ${id}`,
    evidence: { eventSequence: String(timestampMs), correlationKey: target }, policyGeneration: 7,
  }
}

function checkpoint(createdAtMs) {
  return {
    schemaVersion: 1, createdAtMs, lastEventSequence: '17', policyGeneration: 7,
    processNodes: [{ pid: 42, parentPid: 4, createTimeMs: 1000, imagePath: 'C:\\sample.exe', processName: 'sample.exe',
      available: true, processKey: '42:1000', parentProcessKey: null, state: 'running', firstSeenMs: 1000,
      lastSeenMs: createdAtMs, exitTimeMs: null }],
    fileIdentities: [],
  }
}

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-incidents-'))
  try {
    compile()
    const { EdrIncidentStore } = require(compiledModule('main/modules/edr_incident_store.ts'))
    const store = new EdrIncidentStore(storageRoot, { now: () => 30_000, incidentWindowMs: 60_000, maxIncidents: 10 })
    const first = store.recordFindings([finding('f1', 10_000)])[0]
    const merged = store.recordFindings([finding('f2', 20_000, '42:1000', 'critical')])[0]
    assert.equal(merged.id, first.id, 'same rule/process/correlation key did not aggregate')
    assert.deepEqual(merged.findingIds, ['f1', 'f2'])
    assert.equal(merged.severity, 'critical', 'incident severity did not increase')
    store.attachResponse(first.id, 'response-1')
    store.attachResponse(first.id, 'response-1')
    assert.deepEqual(store.loadIncidents().find((item) => item.id === first.id).responseIds, ['response-1'],
      'incident response attachment was not durable and idempotent')

    const otherProcess = store.recordFindings([finding('f3', 21_000, '43:1001')])[0]
    assert.notEqual(otherProcess.id, first.id, 'different process instance was merged')
    const otherTarget = store.recordFindings([finding('f4', 22_000, '42:1000', 'low', 'C:\\Data\\two.bin')])[0]
    assert.notEqual(otherTarget.id, first.id, 'different correlation target was merged')

    store.updateStatus(first.id, 'closed')
    const afterClose = store.recordFindings([finding('f5', 23_000)])[0]
    assert.notEqual(afterClose.id, first.id, 'closed incident accepted an unrelated new finding')
    assert.equal(store.loadIncidents().length, 4)

    store.saveCheckpoint(checkpoint(30_000))
    assert.equal(store.loadCheckpoint().lastEventSequence, '17')

    const checkpointCapRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-checkpoint-cap-'))
    const checkpointBounded = new EdrIncidentStore(checkpointCapRoot, { maxCheckpointBytes: 1500 })
    checkpointBounded.saveCheckpoint({
      ...checkpoint(30_000),
      fileIdentities: Array.from({ length: 100 }, (_, index) => ({ path: `C:\\Data\\${index}-${'x'.repeat(100)}` })),
    })
    assert(statSync(join(checkpointCapRoot, 'checkpoint.json')).size <= 2000, 'checkpoint primary exceeded byte cap')
    assert(statSync(join(checkpointCapRoot, 'checkpoint.backup.json')).size <= 2000, 'checkpoint backup exceeded byte cap')
    assert(checkpointBounded.loadCheckpoint().fileIdentities.length < 100, 'checkpoint was not compacted')
    rmSync(checkpointCapRoot, { recursive: true, force: true })

    writeFileSync(join(storageRoot, 'incidents.json'), '{broken', 'utf8')
    const recovered = new EdrIncidentStore(storageRoot, { now: () => 30_000 })
    assert.equal(recovered.loadIncidents().length, 4, 'incident backup did not recover corrupt primary')
    assert.equal(recovered.health().state, 'degraded')

    const checkpointPrimary = join(storageRoot, 'checkpoint.json')
    writeFileSync(checkpointPrimary, readFileSync(checkpointPrimary, 'utf8').replace('"17"', '"18"'), 'utf8')
    assert.equal(new EdrIncidentStore(storageRoot, { now: () => 30_000 }).loadCheckpoint().lastEventSequence, '17',
      'checkpoint backup was not selected')

    const retentionRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-incident-retention-'))
    const retained = new EdrIncidentStore(retentionRoot, { now: () => 200_000, maxAgeMs: 50_000, maxBytes: 1500 })
    retained.recordFindings([finding('old', 100_000, '1:1', 'high', `C:\\${'o'.repeat(900)}`)])
    retained.recordFindings([
      finding('new-1', 190_000, '2:2', 'high', `C:\\${'a'.repeat(900)}`),
      finding('new-2', 191_000, '3:3', 'high', `C:\\${'b'.repeat(900)}`),
    ])
    const boundedIncidents = retained.loadIncidents()
    assert(!boundedIncidents.some((item) => item.findingIds.includes('old')), 'expired incident was retained')
    assert(Buffer.byteLength(JSON.stringify(boundedIncidents), 'utf8') <= 1500, 'incident byte retention cap was exceeded')

    writeFileSync(join(retentionRoot, 'incidents.json.99999.1.tmp'), 'stale incident snapshot', 'utf8')
    writeFileSync(join(retentionRoot, 'checkpoint.backup.json.99999.2.tmp'), 'stale checkpoint snapshot', 'utf8')
    new EdrIncidentStore(retentionRoot, { maxBytes: 1500 })
    assert(!existsSync(join(retentionRoot, 'incidents.json.99999.1.tmp')), 'stale incident temp file was not reclaimed')
    assert(!existsSync(join(retentionRoot, 'checkpoint.backup.json.99999.2.tmp')), 'stale checkpoint temp file was not reclaimed')

    const startupCapRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-incident-startup-cap-'))
    const permissive = new EdrIncidentStore(startupCapRoot, { maxBytes: 1024 * 1024 })
    permissive.recordFindings(Array.from({ length: 20 }, (_, index) =>
      finding(`startup-${index}`, 300_000 + index, `${index}:1`, 'high', `C:\\${String(index)}-${'x'.repeat(900)}`)))
    const startupBounded = new EdrIncidentStore(startupCapRoot, { maxBytes: 1500 })
    assert(Buffer.byteLength(JSON.stringify(startupBounded.loadIncidents()), 'utf8') <= 1500,
      'existing incident data was not compacted during startup')
    rmSync(startupCapRoot, { recursive: true, force: true })
    rmSync(retentionRoot, { recursive: true, force: true })

    writeFileSync(join(storageRoot, 'incidents.backup.json'), '{broken', 'utf8')
    assert.throws(() => new EdrIncidentStore(storageRoot).loadIncidents(), /EDR_INCIDENT_STORE_CORRUPT/)

    process.stdout.write('EDR incident store tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
