const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-windows-adapter-'))

try {
  const outfile = join(output, 'adapter.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/im_text/platform/windows/adapter.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const { createWindowsImTextAdapter } = require(outfile)
  let handlers
  let lastInstall
  let lastPublished
  let cacheClosed = false
  const native = {
    cache: {
      create: () => ({ mappingName: 'Local\\private-cache', nonce: 'a'.repeat(32) }),
      publish: value => { lastPublished = structuredClone(value); return true },
      remove: () => true, close: () => { cacheClosed = true },
    },
    uia: {
      discover: input => ({ state: 'active', editor: { processId: input.processId,
        processCreateTimeMs: input.processCreateTimeMs, topLevelWindow: input.descriptor.topLevelWindow,
        editorWindow: input.descriptor.editorWindow, runtimeId: 'uia:1.2.3', isPassword: false, pattern: 'StandardEdit' } }),
      snapshot: editor => ({ state: 'active', text: 'secret', runtimeId: editor.runtimeId }),
      watch: () => 'native-watch', unwatch: () => true,
    },
    hook: {
      contentEpoch: () => 0,
      install: input => { lastInstall = structuredClone(input); return { success: true, win32Error: 0, hookId: 'native-hook' } },
      setContext: () => true, remove: () => ({ success: true, win32Error: 0 }), status: () => [],
    },
  }
  const discovery = { subscribe: value => { handlers = value; return () => { handlers = undefined } } }
  const adapter = createWindowsImTextAdapter({ native, discovery,
    hookDlls: { x86: 'x86.dll', x64: 'x64.dll' } })
  const opened = adapter.verdicts.open({ sessionId: 1, sessionPrincipal: 'S-1-5-21-1000' }, 16)
  assert.deepEqual(opened, { success: true })
  let neutralTarget
  adapter.discovery.subscribe({ started: target => { neutralTarget = target }, exited: () => {} })
  handlers.started({ adapterId: 'test-chat', processId: 400, processCreateTimeMs: 123456,
    architecture: 'x64', imageName: 'chat', publisher: 'Trusted', uiThreadId: 20,
    topLevelWindow: '0x1001', editorWindow: '0x1002', sendWindow: '0x1003', sendCommandId: 1001 })
  assert.deepEqual(neutralTarget.identity, { platform: 'windows', processId: 400,
    processInstanceId: 'created:123456', targetId: 'windows:400:123456',
    surfaceId: 'surface:1001', editorId: 'editor:1002' })
  const profile = { schemaVersion: 1, adapterId: 'test-chat', platforms: ['windows'],
    process: { names: ['chat'], publishers: ['Trusted'], architectures: ['x64'] },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true } }
  const probe = adapter.editors.probe(neutralTarget, profile)
  assert.equal(probe.state, 'active')
  assert.equal(probe.editor.editorId, 'editor:1002')
  const installed = adapter.interception.install(neutralTarget, probe.editor, { policyGeneration: 7 })
  assert.deepEqual(installed, { success: true, handle: 'windows-interception:1' })
  assert.deepEqual(adapter.editors.snapshot(probe.editor), { state: 'active', text: 'secret',
    editorId: 'editor:1002', versionToken: '0' })
  assert.equal(lastInstall.hookDllPath, 'x64.dll')
  assert.equal(lastInstall.topLevelWindow, '0x1001')
  assert.equal(lastInstall.mappingName, 'Local\\private-cache')
  assert.equal(lastInstall.nonce, 'a'.repeat(32))
  assert.equal(adapter.verdicts.publish({ schemaVersion: 1, ...neutralTarget.identity, contentRevision: 1,
    contentSha256: 'b'.repeat(64), policyGeneration: 7, action: 'block', ruleIds: ['regex:1'],
    createdAtMonotonicMs: 1, expiresAtMonotonicMs: 3001 }), true)
  assert.equal(lastPublished.topLevelWindow, '0x1001')
  assert.equal(lastPublished.editorRuntimeId, 'uia:1.2.3')
  assert.equal(lastPublished.processCreateTimeMs, 123456)
  assert.equal(lastPublished.targetId, undefined)
  adapter.interception.remove(installed.handle)
  let armTarget
  adapter.discovery.subscribe({ started: target => { armTarget = target }, exited: () => {} })
  handlers.started({ adapterId: 'test-chat', processId: 401, processCreateTimeMs: 123457,
    architecture: 'arm64', imageName: 'chat', publisher: 'Trusted', uiThreadId: 21,
    topLevelWindow: '0x2001', editorWindow: '0x2002', sendWindow: '0x2003', sendCommandId: 1001 })
  assert.equal(armTarget, undefined, 'Windows arm64 target was exposed without a supported Hook binary')
  adapter.verdicts.close()
  assert.equal(cacheClosed, true)
  process.stdout.write('IM Windows adapter tests passed.\n')
} finally {
  rmSync(output, { recursive: true, force: true })
}
