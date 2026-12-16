const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const application = join(root, 'src/electron/main/im_text/application')
const output = mkdtempSync(join(tmpdir(), 'ps-im-application-'))

try {
  const outfile = join(output, 'agent.cjs')
  buildSync({ entryPoints: [join(application, 'agent.ts')], outfile, bundle: true,
    platform: 'node', format: 'cjs', logLevel: 'silent' })
  const { ImTextAgent } = require(outfile)
  let now = 100
  let lifecycle
  let changed
  const timers = []
  const published = []
  const logs = []
  let activeInterceptions = 0
  const target = { adapterId: 'test-chat', architecture: 'x64', imageName: 'chat', publisher: 'Trusted',
    identity: { platform: 'windows', processId: 20, processInstanceId: 'created:1', targetId: 'target-1',
      surfaceId: 'surface-1', editorId: 'editor-1' } }
  const editor = { ...target.identity, passwordProtected: false, readableText: true }
  let currentText = ''
  let failSnapshot = false
  const adapter = {
    platform: 'windows',
    discovery: { subscribe: handlers => { lifecycle = handlers; return () => { lifecycle = undefined } } },
    editors: {
      probe: () => ({ state: 'active', editor }),
      snapshot: () => {
        if (failSnapshot) { failSnapshot = false; return { state: 'degraded', errorCode: 'IM_EDITOR_SNAPSHOT_UNAVAILABLE' } }
        return { state: 'active', text: currentText, editorId: editor.editorId }
      },
      watch: (_editor, callback) => { changed = callback; return 'watch-1' },
      unwatch: () => true,
    },
    interception: {
      install: () => { activeInterceptions++; return { success: true, handle: 'intercept-1' } },
      update: () => true,
      remove: () => { activeInterceptions--; return { success: true } },
    },
    verdicts: {
      open: () => ({ success: true }),
      publish: verdict => { published.push(structuredClone(verdict)); return true },
      remove: () => true,
      close: () => {},
    },
    health: () => ({ state: 'active', errorCode: null }),
  }
  const policy = { schemaVersion: 1, enabled: true, failureMode: 'audit', keywords: [],
    regexPatterns: ['SECRET-[0-9]+'], dictionaries: [], labels: [], maximumCharacters: 32768, verdictTtlMs: 3000 }
  const profile = { schemaVersion: 1, adapterId: 'test-chat', platforms: ['windows'],
    process: { names: ['chat'], publishers: ['Trusted'], architectures: ['x64'] },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true } }
  const agent = new ImTextAgent({ sessionId: 1, sessionPrincipal: 'principal-1', policyGeneration: 3,
    policy, profiles: [profile], debounceMs: 100, maxTargets: 2 }, {
    adapter, monotonicMs: () => now, nowIso: () => new Date(1700000000000 + now).toISOString(),
    schedule: (callback, delay) => { const timer = { at: now + delay, callback, active: true }; timers.push(timer); return () => { timer.active = false } },
    logger: { info: (code, fields) => logs.push({ code, fields }), error: (code, fields) => logs.push({ code, fields }) },
  })
  const advance = async milliseconds => {
    now += milliseconds
    for (const timer of timers.filter(item => item.active && item.at <= now)) { timer.active = false; await timer.callback() }
  }

  ;(async () => {
    await agent.start()
    await lifecycle.started(target)
    assert.equal(activeInterceptions, 1)
    currentText = 'SECRET-1'; changed()
    currentText = 'SECRET-7'; changed()
    await advance(100)
    assert.equal(published.length, 1)
    assert.equal(published[0].action, 'block')
    assert.equal(published[0].targetId, 'target-1')
    assert.equal(published[0].contentRevision, 2)
    assert.equal(JSON.stringify(published).includes('SECRET-7'), false)
    assert.equal(JSON.stringify(logs).includes('SECRET-7'), false)
    failSnapshot = true; changed()
    await advance(100)
    assert.equal(published.length, 1)
    await advance(100)
    assert.equal(published.length, 2, 'transient snapshot failure stopped evaluation retries')
    await lifecycle.exited(target.identity)
    assert.equal(activeInterceptions, 0)
    await agent.stop()

    const disabled = new ImTextAgent({ sessionId: 2, sessionPrincipal: 'principal-2', policyGeneration: 1,
      policy: { ...policy, enabled: false }, profiles: [], debounceMs: 100, maxTargets: 2 }, {
      adapter, monotonicMs: () => now, nowIso: () => new Date(1700000000000).toISOString(),
      schedule: () => () => {}, logger: { info: () => {}, error: () => {} },
    })
    await disabled.start()
    await lifecycle.started(target)
    assert.equal(activeInterceptions, 0, 'disabled configuration installed an interception')
    await lifecycle.exited(target.identity)
    assert.deepEqual(disabled.status(), [], 'non-active target left stale health after process exit')
    await disabled.stop()

    const forbidden = /(?:electron|native_loader|process\.platform|\bHWND\b|\bSID\b|\bUIA\b|hookDll|mappingName|sendCommandId|win32Error)/u
    for (const file of ['ports.ts', 'agent.ts']) {
      assert.doesNotMatch(readFileSync(join(application, file), 'utf8'), forbidden, `${file} contains platform coupling`)
    }
    process.stdout.write('IM application boundary tests passed.\n')
  })().catch(error => { console.error(error); process.exitCode = 1 })
} finally {
  process.on('exit', () => rmSync(output, { recursive: true, force: true }))
}
