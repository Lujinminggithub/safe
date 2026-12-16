const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-platform-factory-'))

try {
  const outfile = join(output, 'factory.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/im_text/platform/factory.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const { createImTextPlatformAdapter } = require(outfile)
  const inertNative = {
    monotonicMs: () => 0,
    cache: { create: () => ({ mappingName: 'Local\\x', nonce: 'a'.repeat(32) }), publish: () => true,
      remove: () => true, close: () => {} },
    uia: { discover: () => ({ state: 'unsupported' }), snapshot: () => ({ state: 'unsupported' }),
      watch: () => null, unwatch: () => false },
    hook: { contentEpoch: () => 0, install: () => ({ success: false, win32Error: 1 }), setContext: () => false,
      remove: () => ({ success: false, win32Error: 1 }), status: () => [] },
  }
  const discovery = { subscribe: () => () => {} }
  const windows = createImTextPlatformAdapter({ runtimePlatform: 'win32', native: inertNative,
    discovery, hookDlls: { x86: 'x86.dll', x64: 'x64.dll' } })
  assert.equal(windows.platform, 'windows')
  assert.deepEqual(windows.health(), { state: 'active', errorCode: null })

  for (const [runtimePlatform, platform] of [['linux', 'linux'], ['darwin', 'macos']]) {
    const adapter = createImTextPlatformAdapter({ runtimePlatform })
    assert.equal(adapter.platform, platform)
    assert.deepEqual(adapter.health(), { state: 'unsupported', errorCode: 'IM_PLATFORM_UNSUPPORTED' })
    let started = false
    const unsubscribe = adapter.discovery.subscribe({ started: () => { started = true }, exited: () => {} })
    unsubscribe()
    assert.equal(started, false)
    assert.deepEqual(adapter.verdicts.open({ sessionId: 1, sessionPrincipal: 'user' }, 16),
      { success: false, errorCode: 'IM_PLATFORM_UNSUPPORTED' })
  }

  const missing = createImTextPlatformAdapter({ runtimePlatform: 'win32', native: null, discovery, hookDlls: null })
  assert.equal(missing.platform, 'windows')
  assert.deepEqual(missing.health(), { state: 'unsupported', errorCode: 'IM_PLATFORM_CAPABILITY_MISSING' })
  process.stdout.write('IM platform factory tests passed.\n')
} finally {
  rmSync(output, { recursive: true, force: true })
}
