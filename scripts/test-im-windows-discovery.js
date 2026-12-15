const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')
const root = resolve(__dirname, '..'); const output = mkdtempSync(join(tmpdir(), 'ps-im-discovery-'))
try {
  const outfile = join(output, 'discovery.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/im_text/platform/windows/target_discovery.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const { WindowsPollingTargetDiscovery } = require(outfile)
  let candidates = [{ processId: 10, uiThreadId: 20, topLevelWindow: '0x1001', editorWindow: '0x1002',
    sendWindow: '0x1003', sendCommandId: 1001, className: 'ChatWindow', title: 'Chat' }]
  let tick
  const discovery = new WindowsPollingTargetDiscovery({
    enumerateCandidates: () => candidates,
    resolveProcess: () => ({ available: true, createTimeMs: 123456, imagePath: 'C:\\Apps\\chat.exe',
      signatureTrusted: true, publisher: 'Trusted Publisher', architecture: 'x64' }),
    profiles: [{ adapterId: 'chat', processNames: ['chat.exe'], publishers: ['Trusted Publisher'],
      architectures: ['x64'], topLevelClasses: ['ChatWindow'], titlePatterns: [] }],
    schedule: callback => { tick = callback; return () => { tick = undefined } },
  })
  const started = []; const exited = []
  const stop = discovery.subscribe({ started: value => started.push(value), exited: value => exited.push(value) })
  assert.equal(started.length, 1)
  assert.equal(started[0].processCreateTimeMs, 123456)
  assert.equal(started[0].publisher, 'Trusted Publisher')
  candidates = []; tick()
  assert.deepEqual(exited, [{ processId: 10, processCreateTimeMs: 123456 }])
  stop()

  const rejected = new WindowsPollingTargetDiscovery({ enumerateCandidates: () => candidates,
    resolveProcess: () => ({ available: true, signatureTrusted: false }), profiles: [],
    schedule: () => () => {} })
  let untrustedStarted = false
  rejected.subscribe({ started: () => { untrustedStarted = true }, exited: () => {} })
  assert.equal(untrustedStarted, false)
  process.stdout.write('IM Windows discovery tests passed.\n')
} finally { rmSync(output, { recursive: true, force: true }) }
