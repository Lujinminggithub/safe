const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-bootstrap-'))

try {
  const outfile = join(output, 'bootstrap.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/im_text/bootstrap.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  const bootstrap = { schemaVersion: 1, sessionId: 1, userSid: 'S-1-5-21-1000',
    brokerPipe: '\\\\.\\pipe\\PersonalSaferImAgent', cacheMappingName: 'Local\\PersonalSafer-ImVerdict-test',
    cacheNonce: 'a'.repeat(32), policyGeneration: 7 }
  const argument = `--im-session-agent=${Buffer.from(JSON.stringify(bootstrap)).toString('base64url')}`
  assert.deepEqual(api.parseImAgentBootstrap(argument), bootstrap)
  assert.throws(() => api.parseImAgentBootstrap(`--im-session-agent=${Buffer.from(JSON.stringify({
    ...bootstrap, text: 'SECRET-7',
  })).toString('base64url')}`), /IM_AGENT_BOOTSTRAP_INVALID/)

  let factoryCalls = 0
  let opened = 0
  let closed = 0
  const adapter = { platform: 'windows', discovery: { subscribe: () => () => {} },
    editors: { probe: () => ({ state: 'unsupported' }), snapshot: () => ({ state: 'unsupported' }),
      watch: () => null, unwatch: () => false },
    interception: { install: () => ({ success: false }), update: () => false, remove: () => ({ success: false }) },
    verdicts: { open: () => { opened++; return { success: true } }, publish: () => false,
      remove: () => false, close: () => { closed++ } },
    health: () => ({ state: 'active', errorCode: null }) }
  const policy = { schemaVersion: 1, enabled: false, failureMode: 'audit', keywords: [], regexPatterns: [],
    dictionaries: [], labels: [], maximumCharacters: 32768, verdictTtlMs: 3000 }
  const profile = { schemaVersion: 1, adapterId: 'test-chat', platforms: ['windows'],
    process: { names: ['chat'], publishers: ['Trusted'], architectures: ['x64'] },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true } }
  const runtime = api.createImTextAgentRuntime(bootstrap, { policy, profiles: [profile], debounceMs: 100, maxTargets: 2 }, {
    runtimePlatform: 'win32', createAdapter: input => { factoryCalls++; assert.equal(input.runtimePlatform, 'win32'); return adapter },
    monotonicMs: () => 1, nowIso: () => new Date(1700000000000).toISOString(),
    schedule: () => () => {}, logger: { info: () => {}, error: () => {} },
  })
  ;(async () => {
    await runtime.start(); await runtime.start()
    assert.equal(factoryCalls, 1)
    assert.equal(opened, 1)
    await runtime.stop(); await runtime.stop()
    assert.equal(closed, 1)
    process.stdout.write('IM bootstrap runtime tests passed.\n')
  })().catch(error => { console.error(error); process.exitCode = 1 })
} finally {
  process.on('exit', () => rmSync(output, { recursive: true, force: true }))
}
