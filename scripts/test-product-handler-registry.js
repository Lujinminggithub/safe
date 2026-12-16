const { strict: assert } = require('assert')
const Module = require('module')
const { mkdtempSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-product-ipc-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileRegistry() {
  const result = spawnSync(process.execPath, [
    compiler,
    join(electronRoot, 'main', 'ipc', 'product_handler_registry.ts'),
    '--outDir', outputRoot,
    '--module', 'commonjs',
    '--target', 'ES2022',
    '--moduleResolution', 'node',
    '--rootDir', electronRoot,
    '--esModuleInterop',
    '--skipLibCheck',
    '--strict',
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stdout || result.stderr || 'registry compilation failed')
}

async function main() {
  compileRegistry()
  const originalLoad = Module._load
  Module._load = function mockedLoad(request, parent, isMain) {
    if (request === 'electron') {
      return {
        app: { getName: () => 'PersonalSafer', getVersion: () => '1.0.0.1' },
        BrowserWindow: { fromWebContents: () => null },
        ipcMain: { handle: () => {}, on: () => {} },
      }
    }
    if (request.endsWith('/modules/broker_client') || request === '../modules/broker_client') {
      return { requestBroker: () => Promise.reject(new Error('unexpected default broker call')) }
    }
    return originalLoad.call(this, request, parent, isMain)
  }

  try {
    const { registerProductHandlers } = require(compiledModule('main/ipc/product_handler_registry.ts'))
    const handles = new Map()
    const listeners = new Map()
    const calls = []
    let closed = 0
    const dependencies = {
      ipc: {
        handle: (channel, handler) => handles.set(channel, handler),
        on: (channel, listener) => listeners.set(channel, listener),
      },
      findWindowFromSender: (sender) => sender === 'known-sender' ? { close: () => { closed += 1 } } : null,
      requestAgent: async (method, params) => {
        calls.push([method, params])
        if (method === 'agent.summary') return { state: 'protected' }
        return [{ id: 'event-1' }]
      },
      readAppInfo: () => ({ name: 'PersonalSafer', version: '1.0.0.1', platform: 'win32', arch: 'x64' }),
    }

    registerProductHandlers(dependencies)
    assert.equal(typeof handles.get('dlp:get-im-text-status'), 'function', 'product registry omits IM status')
    await handles.get('dlp:get-im-text-status')({})
    assert.deepEqual(calls.shift(), ['im.text.status', undefined])
    assert.deepEqual([...handles.keys()].sort(), [
      'agent:cancel-scan', 'agent:delete-finding', 'agent:get-computer-info', 'agent:get-events',
      'agent:get-scan-findings', 'agent:get-scans', 'agent:get-summary', 'agent:pause-scan',
      'agent:restore-finding', 'agent:resume-scan', 'agent:review-finding', 'agent:start-scan', 'app:get-info',
      'cleanup:cancel', 'cleanup:execute', 'cleanup:scan',
      'dlp:get-im-text-status',
    ])
    assert.deepEqual([...listeners.keys()], ['app:close-window'])
    assert.deepEqual(await handles.get('app:get-info')(), {
      name: 'PersonalSafer', version: '1.0.0.1', platform: 'win32', arch: 'x64',
    })
    assert.deepEqual(await handles.get('agent:get-summary')({}, undefined), { state: 'protected' })
    assert.deepEqual(calls.shift(), ['agent.summary', undefined])
    await assert.rejects(
      () => handles.get('agent:get-summary')({}, { extra: true }),
      (error) => error.message === 'AGENT_SUMMARY_PARAMS_INVALID',
    )
    await assert.rejects(
      () => handles.get('agent:get-summary')({}, 'unexpected'),
      (error) => error.message === 'AGENT_SUMMARY_PARAMS_INVALID',
    )
    assert.equal(calls.length, 0, 'invalid summary params reached the broker')
    assert.deepEqual(await handles.get('agent:get-events')({}, 17), [{ id: 'event-1' }])
    assert.deepEqual(calls.shift(), ['agent.events', { limit: 17 }])
    assert.deepEqual(await handles.get('agent:get-events')({}, undefined), [{ id: 'event-1' }])
    assert.deepEqual(calls.shift(), ['agent.events', undefined])
    await assert.rejects(() => handles.get('agent:get-events')({}, 0), /AGENT_EVENTS_PARAMS_INVALID/)
    await assert.rejects(() => handles.get('agent:get-events')({}, '5'), /AGENT_EVENTS_PARAMS_INVALID/)
    assert.equal(calls.length, 0, 'invalid event limits reached the broker')

    const operationId = `cleanup-op-${'a'.repeat(8)}-${'b'.repeat(4)}-${'c'.repeat(4)}-${'d'.repeat(4)}-${'e'.repeat(12)}`
    await handles.get('cleanup:scan')({}, { ruleIds: ['user-temp', 'vscode-cache'], operationId })
    assert.deepEqual(calls.shift(), ['cleanup.scan', { ruleIds: ['user-temp', 'vscode-cache'], operationId }])
    await handles.get('cleanup:cancel')({}, operationId)
    assert.deepEqual(calls.shift(), ['cleanup.cancel', { operationId }])
    await assert.rejects(() => handles.get('cleanup:scan')({}, { ruleIds: ['C:\\Windows'], operationId }), /CLEANUP_RULE_ID_INVALID/)
    await assert.rejects(() => handles.get('cleanup:scan')({}, { ruleIds: ['user-temp', 'user-temp'], operationId }), /CLEANUP_RULE_ID_INVALID/)
    await handles.get('cleanup:execute')({}, { planId: `cleanup-${'a'.repeat(8)}-${'b'.repeat(4)}-${'c'.repeat(4)}-${'d'.repeat(4)}-${'e'.repeat(12)}`, digest: 'a'.repeat(64), operationId })
    assert.equal(calls.shift()[0], 'cleanup.execute')
    await assert.rejects(() => handles.get('cleanup:execute')({}, { planId: 'cleanup-bad', digest: 'a'.repeat(64), operationId, path: 'C:\\' }), /CLEANUP_PLAN_INVALID/)
    assert.equal(calls.length, 0, 'invalid cleanup params reached the broker')

    const findingId = `finding-${'a'.repeat(8)}-${'b'.repeat(4)}-${'c'.repeat(4)}-${'d'.repeat(4)}-${'e'.repeat(12)}`
    await handles.get('agent:get-scan-findings')({}, { scanTaskId: 'scan-abc', limit: 25, offset: 5 })
    assert.deepEqual(calls.shift(), ['malware.scan.findings', {
      scanTaskId: 'scan-abc', verdict: undefined, status: undefined, limit: 25, offset: 5,
    }])
    await handles.get('agent:review-finding')({}, findingId)
    assert.deepEqual(calls.shift(), ['malware.finding.review', { id: findingId }])
    await assert.rejects(() => handles.get('agent:delete-finding')({}, 'C:\\bad.exe'), /AGENT_FINDING_ID_INVALID/)
    assert.equal(calls.length, 0, 'invalid finding id reached the broker')

    listeners.get('app:close-window')({ sender: 'known-sender' })
    listeners.get('app:close-window')({ sender: 'unknown-sender' })
    assert.equal(closed, 1)

    dependencies.requestAgent = async () => { throw new Error('pipe=C:\\private\\token broker secret') }
    await assert.rejects(
      () => handles.get('agent:get-summary')({}, undefined),
      (error) => error.message === 'AGENT_SUMMARY_UNAVAILABLE' && !error.message.includes('private'),
    )
    await assert.rejects(
      () => handles.get('agent:get-events')({}, 5),
      (error) => error.message === 'AGENT_EVENTS_UNAVAILABLE' && !error.message.includes('private'),
    )

    process.stdout.write('Product handler registry contract passed.\n')
  } finally {
    Module._load = originalLoad
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
