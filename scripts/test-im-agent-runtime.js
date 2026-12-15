const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-agent-'))

const descriptor = {
  schemaVersion: 1, adapterId: 'test-chat',
  process: { names: ['chat.exe'], publishers: ['Trusted Publisher'], architectures: ['x64'] },
  windows: { topLevelClasses: ['TestChat'], titlePatterns: [] },
  editor: { automationIds: ['compose'], controlTypes: ['Edit'], patterns: ['ValuePattern'], allowStandardEditFallback: true },
  send: { automationIds: ['send'], names: ['Send'], keyboardGestures: ['Enter'], newlineGestures: ['Ctrl+Enter'] },
  capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true },
}
const policy = {
  schemaVersion: 1, enabled: true, failureMode: 'audit', keywords: [], regexPatterns: ['SECRET-[0-9]+'],
  dictionaries: [], labels: [], maximumCharacters: 32768, verdictTtlMs: 3000,
}

function target(overrides = {}) {
  return {
    adapterId: 'test-chat', processId: 400, processCreateTimeMs: 123456, architecture: 'x64',
    imageName: 'chat.exe', publisher: 'Trusted Publisher', uiThreadId: 20,
    topLevelWindow: '0x1001', editorWindow: '0x1002', sendWindow: '0x1003', sendCommandId: 1001,
    ...overrides,
  }
}

function harness(api, overrides = {}) {
  let now = 1000
  let subscriber
  let timerId = 0
  const timers = new Map()
  const texts = new Map()
  const watches = new Map()
  const hooks = []
  const published = []
  const logs = []
  const cache = {
    create: () => ({ mappingName: 'Local\\test-cache', nonce: 'a'.repeat(32) }),
    publish: verdict => { published.push(structuredClone(verdict)); return true },
    remove: () => true, close: () => {},
  }
  const native = {
    cache,
    uia: {
      discover: input => overrides.discover?.(input) || ({ state: 'active', editor: {
        processId: input.processId, processCreateTimeMs: input.processCreateTimeMs,
        topLevelWindow: input.descriptor.topLevelWindow, editorWindow: input.descriptor.editorWindow,
        runtimeId: `hwnd:${input.descriptor.editorWindow.slice(2)}`, isPassword: false, pattern: 'StandardEdit',
      } }),
      snapshot: editor => ({ state: 'active', text: texts.get(editor.processId) || '', runtimeId: editor.runtimeId }),
      watch: (editor, callback) => { const id = `watch-${editor.processId}`; watches.set(id, callback); return id },
      unwatch: id => watches.delete(id),
    },
    hook: {
      install: input => { const value = { id: `hook-${input.processId}`, input }; hooks.push(value); return { success: true, win32Error: 0, hookId: value.id } },
      setContext: () => true,
      remove: id => { const index = hooks.findIndex(item => item.id === id); if (index >= 0) hooks.splice(index, 1); return { success: true, win32Error: 0 } },
      status: () => hooks.map(item => ({ hookId: item.id, active: true })),
    },
  }
  const dependencies = {
    native,
    targets: { subscribe: handlers => { subscriber = handlers; return () => { subscriber = undefined } } },
    evaluateImText: api.evaluateImText,
    monotonicMs: () => now,
    schedule: (callback, delay) => { const id = ++timerId; timers.set(id, { at: now + delay, callback }); return () => timers.delete(id) },
    logger: { info: (code, fields) => logs.push({ level: 'info', code, fields }), error: (code, fields) => logs.push({ level: 'error', code, fields }) },
    nowIso: () => new Date(1700000000000 + now).toISOString(),
  }
  return {
    dependencies, native, hooks, published, logs,
    emitStarted: value => subscriber.started(value),
    emitExited: value => subscriber.exited(value),
    emitText: async (processId, text) => { texts.set(processId, text); const callback = watches.get(`watch-${processId}`); callback?.({ event: 'valueChanged' }) },
    advance: async milliseconds => {
      now += milliseconds
      for (;;) {
        const due = [...timers.entries()].filter(([, timer]) => timer.at <= now).sort((a, b) => a[1].at - b[1].at)
        if (!due.length) break
        for (const [id, timer] of due) { timers.delete(id); await timer.callback() }
      }
    },
  }
}

try {
  const outfile = join(output, 'agent.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/im_text_agent.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  const entryOutfile = join(output, 'entry.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/im_agent_entry.ts')], outfile: entryOutfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const entry = require(entryOutfile)
  const bootstrap = {
    schemaVersion: 1, sessionId: 1, userSid: 'S-1-5-21-1000',
    brokerPipe: '\\\\.\\pipe\\PersonalSaferImAgent', cacheMappingName: 'Local\\PersonalSafer-ImVerdict-test',
    cacheNonce: 'a'.repeat(32), policyGeneration: 7,
  }
  const argument = `--im-session-agent=${Buffer.from(JSON.stringify(bootstrap)).toString('base64url')}`
  assert.deepEqual(entry.parseImAgentBootstrap(argument), bootstrap)
  const unsafeArgument = `--im-session-agent=${Buffer.from(JSON.stringify({ ...bootstrap, text: 'SECRET-7' })).toString('base64url')}`
  assert.throws(() => entry.parseImAgentBootstrap(unsafeArgument), /IM_AGENT_BOOTSTRAP_INVALID/)

  ;(async () => {
    const fake = harness(api)
    const agent = new api.ImTextAgent({ sessionId: 1, userSid: 'S-1-5-21-1000', policyGeneration: 7,
      policy, descriptors: [descriptor], hookDlls: { x64: 'x64-hook.dll', x86: 'x86-hook.dll' }, debounceMs: 100, maxTargets: 1 }, fake.dependencies)
    await agent.start()
    await agent.start()
    const duplicate = new api.ImTextAgent({ sessionId: 1, userSid: 'S-1-5-21-1000', policyGeneration: 7,
      policy, descriptors: [descriptor], hookDlls: { x64: 'x64', x86: 'x86' }, debounceMs: 10, maxTargets: 1 }, harness(api).dependencies)
    await assert.rejects(() => duplicate.start(), /IM_AGENT_SESSION_ALREADY_ACTIVE/)
    await fake.emitStarted(target())
    assert.equal(fake.hooks.length, 1)
    await fake.emitText(400, 'SECRET-1')
    await fake.emitText(400, 'SECRET-7')
    await fake.advance(99)
    assert.equal(fake.published.length, 0)
    await fake.advance(1)
    assert.equal(fake.published.length, 1)
    assert.equal(fake.published[0].action, 'block')
    assert.equal(fake.published[0].contentRevision, 2)
    assert.equal(fake.published[0].expiresAtMonotonicMs, 4100)
    assert.equal(JSON.stringify(fake.published[0]).includes('SECRET-7'), false)
    assert.equal(JSON.stringify(fake.logs).includes('SECRET-7'), false)

    agent.updatePolicy({ policy: { ...policy, regexPatterns: [] }, policyGeneration: 8 })
    await fake.emitText(400, 'SECRET-8')
    await fake.advance(100)
    assert.equal(fake.published.at(-1).action, 'allow')
    assert.equal(fake.published.at(-1).policyGeneration, 8)
    assert.equal(fake.published.at(-1).contentRevision, 3)

    await fake.emitStarted(target({ processId: 401, processCreateTimeMs: 123457 }))
    assert.equal(fake.hooks.length, 1, 'target queue overflow installed a second Hook')
    assert(agent.status().some(item => item.state === 'degraded' && item.lastErrorCode === 'IM_TARGET_LIMIT'))

    await fake.emitExited({ processId: 400, processCreateTimeMs: 123456 })
    assert.equal(fake.hooks.length, 0)
    await agent.stop()
    await agent.stop()

    const mismatch = harness(api)
    const mismatchAgent = new api.ImTextAgent({ sessionId: 2, userSid: 'S-1-5-21-1001', policyGeneration: 7,
      policy, descriptors: [descriptor], hookDlls: { x64: 'x64', x86: 'x86' }, debounceMs: 10, maxTargets: 2 }, mismatch.dependencies)
    await mismatchAgent.start()
    await mismatch.emitStarted(target({ publisher: 'Unknown Publisher' }))
    assert.equal(mismatch.hooks.length, 0)
    assert.equal(mismatchAgent.status()[0].state, 'unsupported')
    await mismatchAgent.stop()

    const password = harness(api, { discover: input => ({ state: 'unsupported', errorCode: 'PASSWORD_EDITOR' }) })
    const passwordAgent = new api.ImTextAgent({ sessionId: 3, userSid: 'S-1-5-21-1002', policyGeneration: 7,
      policy, descriptors: [descriptor], hookDlls: { x64: 'x64', x86: 'x86' }, debounceMs: 10, maxTargets: 2 }, password.dependencies)
    await passwordAgent.start()
    await password.emitStarted(target())
    assert.equal(password.hooks.length, 0)
    assert.equal(passwordAgent.status()[0].lastErrorCode, 'PASSWORD_EDITOR')
    await passwordAgent.stop()

    process.stdout.write('IM session agent runtime tests passed.\n')
  })().catch(error => { console.error(error); process.exitCode = 1 })
} finally {
  process.on('exit', () => rmSync(output, { recursive: true, force: true }))
}
