const { strict: assert } = require('assert')
const { appendFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-response-store-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_response_store.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR response store compilation failed:\n${result.stdout}${result.stderr}`)
}

function response(state, attempts = 0, id = 'response-1', updatedAtMs = 10_000) {
  return {
    schemaVersion: 1, responseId: id, incidentId: 'incident-1', findingId: 'finding-1',
    action: 'terminate_process_tree', state, policyGeneration: 7, requestedAtMs: 9_000,
    updatedAtMs, attempts, errorCode: '', target: { pid: 42, createTimeMs: 1000 }, result: {},
  }
}

function recovery() {
  return {
    schemaVersion: 1, recoveryId: 'recovery-1', responseId: 'response-1', incidentId: 'incident-1',
    findingId: 'finding-1', targetKind: 'file', normalizedTarget: 'c:\\data\\sample.bin',
    originalType: 'file', originalValueDigest: 'a'.repeat(64), aclDigest: 'b'.repeat(64),
    actorProcessKey: '42:1000', policyGeneration: 7, fileIdentity: { volumeSerial: 1, fileId: '9' },
    createdAtMs: 9_500, restoredAtMs: 0, validationState: 'pending',
  }
}

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-responses-'))
  try {
    compile()
    const { EdrResponseStore } = require(compiledModule('main/modules/edr_response_store.ts'))
    const store = new EdrResponseStore(storageRoot)
    store.appendTransition(response('requested'))
    store.appendTransition(response('authorized'))
    store.appendTransition(response('executing', 1))
    store.appendTransition(response('executing', 1))
    assert.equal(store.listTransitions().length, 3, 'idempotent transition was appended twice')
    assert.throws(() => store.appendTransition(response('requested', 0, 'response-1', 11_000)), /EDR_RESPONSE_TRANSITION_INVALID/)
    assert.throws(() => store.appendTransition(response('succeeded', 0)), /EDR_RESPONSE_ATTEMPT_ROLLBACK/)
    store.appendRecovery(recovery())
    assert.equal(store.listRecovery().length, 1)

    const restarted = new EdrResponseStore(storageRoot)
    assert.equal(restarted.getIncomplete().length, 1, 'executing response was not recovered after restart')
    restarted.appendTransition(response('recovered', 1, 'response-1', 12_000))
    assert.equal(restarted.getIncomplete().length, 0)

    const journal = join(storageRoot, 'responses.jsonl')
    appendFileSync(journal, '{"partial":', 'utf8')
    const repaired = new EdrResponseStore(storageRoot)
    assert.equal(repaired.listTransitions().length, 4, 'valid response transitions were lost during tail repair')
    assert.equal(readFileSync(journal, 'utf8').includes('{"partial":'), false)

    const corruptRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-response-corrupt-'))
    const corrupt = new EdrResponseStore(corruptRoot)
    corrupt.appendTransition(response('requested'))
    corrupt.appendTransition(response('authorized'))
    const corruptJournal = join(corruptRoot, 'responses.jsonl')
    writeFileSync(corruptJournal, readFileSync(corruptJournal, 'utf8').replace('terminate_process_tree', 'isolate_network'), 'utf8')
    assert.throws(() => new EdrResponseStore(corruptRoot), /EDR_RESPONSE_STORE_CORRUPT/)
    rmSync(corruptRoot, { recursive: true, force: true })

    const fullRoot = join(storageRoot, 'full')
    const full = new EdrResponseStore(fullRoot, { io: { appendAndSync: () => { throw Object.assign(new Error('disk full'), { code: 'ENOSPC' }) } } })
    assert.throws(() => full.appendTransition(response('requested')), /ENOSPC/)
    assert.equal(full.listTransitions().length, 0, 'failed durable append changed in-memory response state')
    assert.equal(full.health().state, 'degraded')

    const compactRoot = join(storageRoot, 'compact')
    const compact = new EdrResponseStore(compactRoot, { now: () => 200_000, maxAgeMs: 50_000 })
    compact.appendTransition(response('requested', 0, 'old', 100_000))
    compact.appendTransition(response('authorized', 0, 'old', 101_000))
    compact.appendTransition(response('executing', 1, 'old', 102_000))
    compact.appendTransition(response('succeeded', 1, 'old', 103_000))
    compact.appendTransition(response('requested', 0, 'current', 190_000))
    compact.appendTransition(response('authorized', 0, 'current', 191_000))
    compact.compact()
    assert(!compact.listTransitions().some((item) => item.responseId === 'old'), 'expired terminal response was retained')
    assert.equal(compact.getIncomplete()[0].responseId, 'current', 'incomplete response was removed by retention')
    assert(readdirSync(compactRoot).includes('response.snapshot.json'), 'response snapshot was not written before compaction')
    assert(readdirSync(compactRoot).includes('response.snapshot.backup.json'), 'response snapshot backup was not written')
    assert.equal(new EdrResponseStore(compactRoot).getIncomplete()[0].responseId, 'current', 'response snapshot did not survive restart')

    assert(readdirSync(storageRoot).includes('recovery.jsonl'), 'recovery journal was not separated from response journal')
    process.stdout.write('EDR response store tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
