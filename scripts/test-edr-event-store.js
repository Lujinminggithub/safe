const { strict: assert } = require('assert')
const { appendFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-event-store-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_event_store.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR event store compilation failed:\n${result.stdout}${result.stderr}`)
}

function observation(timestampMs, type = 'file_write', details = {}) {
  return { schemaVersion: 1, type, timestampMs, pid: 42, processName: 'sample.exe', path: 'C:\\Data\\sample.bin', details }
}

async function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-events-'))
  try {
    compile()
    assert.throws(() => compiledModule('main/modules/missing-test-module.ts'),
      (error) => error.message.includes('COMPILED_MODULE_NOT_FOUND:')
        && error.message.includes('missing-test-module.ts') && error.message.includes('missing-test-module.js'),
      'missing compiled module error does not identify the source and expected output')
    const { EdrEventStore } = require(compiledModule(join(electronRoot, 'main', 'modules', 'edr_event_store.ts')))
    let now = Date.UTC(2026, 7, 6, 1)
    const store = new EdrEventStore(storageRoot, { now: () => now, maxSegmentBytes: 700, maxQueue: 8 })
    assert.deepEqual(store.enqueue(observation(now)), { accepted: true, sequence: '1' })
    assert.deepEqual(store.enqueue(observation(now + 1)), { accepted: true, sequence: '2' })
    await store.flush()
    assert.equal(store.replay().length, 2)
    assert.equal(store.health().state, 'active')
    assert(existsSync(join(storageRoot, 'events.index.json')), 'primary sequence index was not written')
    assert(existsSync(join(storageRoot, 'events.index.backup.json')), 'backup sequence index was not written')

    for (let index = 0; index < 4; index++) store.enqueue(observation(now + index + 2, 'file_write', { text: 'x'.repeat(250) }))
    await store.flush()
    assert(readdirSync(storageRoot).filter((name) => /^events-.*\.jsonl$/.test(name)).length > 1, 'segment size did not rotate')

    now += 24 * 60 * 60 * 1000
    store.enqueue(observation(now))
    await store.flush()
    assert(readdirSync(storageRoot).some((name) => name.startsWith('events-2026-08-07-')), 'date change did not rotate the segment')

    const segments = readdirSync(storageRoot).filter((name) => /^events-.*\.jsonl$/.test(name)).sort()
    const lastSegment = join(storageRoot, segments.at(-1))
    appendFileSync(lastSegment, '{"partial":', 'utf8')
    const recovered = new EdrEventStore(storageRoot, { now: () => now, maxSegmentBytes: 700 })
    assert.equal(recovered.replay().length, 7, 'valid events were not replayed after tail repair')
    assert.equal(readFileSync(lastSegment, 'utf8').includes('{"partial":'), false, 'partial tail was not truncated')

    const corruptRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-corrupt-'))
    const corrupt = new EdrEventStore(corruptRoot, { now: () => now })
    corrupt.enqueue(observation(now))
    corrupt.enqueue(observation(now + 1))
    await corrupt.flush()
    const corruptSegment = join(corruptRoot, readdirSync(corruptRoot).find((name) => name.endsWith('.jsonl')))
    writeFileSync(corruptSegment, readFileSync(corruptSegment, 'utf8').replace('file_write', 'file_read'), 'utf8')
    const invalid = new EdrEventStore(corruptRoot, { now: () => now })
    assert.equal(invalid.replay().length, 0)
    assert.equal(invalid.health().state, 'degraded', 'middle checksum corruption was not surfaced')
    rmSync(corruptRoot, { recursive: true, force: true })

    let writes = 0
    const full = new EdrEventStore(join(storageRoot, 'full'), {
      now: () => now,
      io: { appendAndSync: () => { writes++; const error = new Error('disk full'); error.code = 'ENOSPC'; throw error } },
    })
    full.enqueue(observation(now))
    await full.flush()
    assert.equal(writes, 1)
    assert.equal(full.health().state, 'degraded')
    assert.equal(full.health().queued, 1, 'disk-full event was discarded from the bounded queue')

    const denied = new EdrEventStore(join(storageRoot, 'denied'), {
      now: () => now,
      io: { appendAndSync: () => { throw Object.assign(new Error('access denied'), { code: 'EPERM' }) } },
    })
    denied.replay = () => { throw Object.assign(new Error('access denied during recovery'), { code: 'EPERM' }) }
    denied.enqueue(observation(now))
    await denied.flush()
    assert.equal(denied.health().state, 'degraded', 'recovery read failure was not contained by the event store')
    assert.equal(denied.health().queued, 1, 'access-denied event was discarded from the bounded queue')

    const uncertainDeniedRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-uncertain-denied-'))
    let uncertainDeniedWrites = 0
    const uncertainDenied = new EdrEventStore(uncertainDeniedRoot, {
      now: () => now,
      io: { appendAndSync: (path, content) => {
        uncertainDeniedWrites++
        appendFileSync(path, content, 'utf8')
        throw Object.assign(new Error('fsync result unavailable'), { code: 'EIO' })
      } },
    })
    const replayUncertainDenied = uncertainDenied.replay.bind(uncertainDenied)
    let denyRecoveryRead = true
    uncertainDenied.replay = () => {
      if (denyRecoveryRead) throw Object.assign(new Error('recovery read denied'), { code: 'EPERM' })
      return replayUncertainDenied()
    }
    uncertainDenied.enqueue(observation(now))
    await uncertainDenied.flush()
    assert.equal(uncertainDenied.health().queued, 1, 'uncertain append was discarded while recovery read was denied')
    denyRecoveryRead = false
    await uncertainDenied.flush()
    assert.equal(uncertainDeniedWrites, 1, 'uncertain durable append was written twice after access recovered')
    assert.equal(uncertainDenied.replay().length, 1, 'uncertain durable append corrupted the event sequence after retry')
    assert.equal(uncertainDenied.health().queued, 0, 'durable uncertain append remained queued after reconciliation')
    assert.equal(uncertainDenied.health().state, 'active', 'event store did not recover after durable reconciliation')
    rmSync(uncertainDeniedRoot, { recursive: true, force: true })

    const bounded = new EdrEventStore(join(storageRoot, 'bounded'), { now: () => now, maxQueue: 1 })
    assert.equal(bounded.enqueue(observation(now)).accepted, true)
    assert.equal(bounded.enqueue(observation(now + 1)).accepted, false)
    assert.equal(bounded.health().dropped, 1)

    const midnightRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-midnight-'))
    const midnight = new EdrEventStore(midnightRoot, { now: () => now })
    midnight.enqueue(observation(Date.UTC(2026, 7, 8, 23, 59)))
    midnight.enqueue(observation(Date.UTC(2026, 7, 9, 0, 1)))
    await midnight.flush()
    const midnightSegments = readdirSync(midnightRoot).filter((name) => name.endsWith('.jsonl'))
    assert(midnightSegments.some((name) => name.startsWith('events-2026-08-08-')), 'batch lost its first event date')
    assert(midnightSegments.some((name) => name.startsWith('events-2026-08-09-')), 'batch did not rotate across midnight')
    rmSync(midnightRoot, { recursive: true, force: true })

    const uncertainRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-uncertain-'))
    const uncertain = new EdrEventStore(uncertainRoot, {
      now: () => now,
      io: { appendAndSync: (path, content) => { appendFileSync(path, content, 'utf8'); throw Object.assign(new Error('fsync failed'), { code: 'EIO' }) } },
    })
    uncertain.enqueue(observation(now))
    await uncertain.flush()
    assert.equal(uncertain.replay().length, 1, 'durable record was lost after an uncertain append result')
    assert.equal(uncertain.health().queued, 0, 'already persisted record was queued for duplicate replay')
    rmSync(uncertainRoot, { recursive: true, force: true })

    const retainedRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-retained-'))
    let retentionNow = Date.UTC(2026, 7, 6)
    const retained = new EdrEventStore(retainedRoot, {
      now: () => retentionNow,
      maxSegmentBytes: 500,
      maxAgeMs: 24 * 60 * 60 * 1000,
      maxTotalBytes: 1000,
    })
    for (let day = 0; day < 3; day++) {
      retentionNow += day ? 24 * 60 * 60 * 1000 : 0
      retained.enqueue(observation(retentionNow, 'file_write', { text: 'r'.repeat(250) }))
      await retained.flush()
    }
    const retainedSegments = readdirSync(retainedRoot).filter((name) => name.endsWith('.jsonl'))
    assert(retainedSegments.every((name) => !name.includes('2026-08-06')), 'expired event segment was retained')
    assert(retainedSegments.reduce((total, name) => total + statSync(join(retainedRoot, name)).size, 0) <= 1000, 'event retention exceeded byte cap')
    rmSync(retainedRoot, { recursive: true, force: true })

    process.stdout.write('EDR event store tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
