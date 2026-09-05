const { strict: assert } = require('node:assert')
const Module = require('node:module')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-agent-store-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')

function compileStore() {
  const result = spawnSync(process.execPath, [
    compiler,
    join(electronRoot, 'renderer', 'src', 'stores', 'agent.ts'),
    join(electronRoot, 'renderer', 'src', 'types', 'global.d.ts'),
    '--outDir', outputRoot,
    '--module', 'commonjs',
    '--target', 'ES2022',
    '--moduleResolution', 'node',
    '--rootDir', electronRoot,
    '--esModuleInterop',
    '--skipLibCheck',
    '--strict',
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stdout || result.stderr || 'agent store compilation failed')
}

function summary(state) {
  return {
    state,
    message: state,
    managementConnected: true,
    lastSyncAt: null,
    deviceName: 'TEST-PC',
    version: '1.0.0.1',
    eventCount: 1,
  }
}

async function main() {
  compileStore()
  const originalLoad = Module._load
  Module._load = function mockedLoad(request, parent, isMain) {
    if (request === 'vue') return { ref: (value) => ({ value }) }
    if (request === 'pinia') return { defineStore: (_id, factory) => factory }
    return originalLoad.call(this, request, parent, isMain)
  }

  try {
    const { useAgentStore } = require(join(outputRoot, 'renderer', 'src', 'stores', 'agent.js'))
    const store = useAgentStore()
    let nextSummary = Promise.resolve(summary('protected'))
    let nextEvents = Promise.resolve([{ id: 'old-event' }])
    global.window = {
      saferAPI: {
        agent: {
          getSummary: () => nextSummary,
          getEvents: () => nextEvents,
        },
      },
    }

    await store.refresh()
    assert.equal(store.summary.value.state, 'protected')
    assert.deepEqual(store.events.value, [{ id: 'old-event' }])

    nextSummary = Promise.resolve(summary('repair_required'))
    nextEvents = Promise.reject(new Error('private event store path'))
    await store.refresh()
    assert.equal(store.summary.value.state, 'repair_required', 'an event failure retained the old healthy summary')
    assert.deepEqual(store.events.value, [{ id: 'old-event' }], 'an event failure discarded the last safe event snapshot')
    assert.equal(store.summaryError.value, null)
    assert.equal(store.eventsError.value, '暂时无法获取安全事件，请稍后重试。')
    assert(!store.eventsError.value.includes('private'))

    nextSummary = Promise.reject(new Error('private broker pipe'))
    nextEvents = Promise.resolve([{ id: 'new-event' }])
    await store.refresh()
    assert.equal(store.summary.value, null, 'a failed summary request retained a stale protected state')
    assert.equal(store.summaryError.value, '无法确认保护状态，请检查客户端服务。')
    assert.deepEqual(store.events.value, [{ id: 'new-event' }], 'a successful event read was lost with summary failure')
    assert.equal(store.eventsError.value, null)
    assert(!store.summaryError.value.includes('private'))

    nextSummary = Promise.resolve(summary('protected'))
    nextEvents = Promise.resolve([{ id: 'stable-event' }])
    await store.refresh()
    global.window.saferAPI.agent.getSummary = () => { throw new Error('private synchronous summary failure') }
    global.window.saferAPI.agent.getEvents = () => { throw new Error('private synchronous event failure') }
    await assert.doesNotReject(() => store.refresh())
    assert.equal(store.summary.value, null, 'a synchronous summary failure retained a stale protected state')
    assert.equal(store.summaryError.value, '无法确认保护状态，请检查客户端服务。')
    assert.deepEqual(store.events.value, [{ id: 'stable-event' }])
    assert.equal(store.eventsError.value, '暂时无法获取安全事件，请稍后重试。')

    let resolveSummary
    let calls = 0
    nextSummary = new Promise((resolve) => { resolveSummary = resolve })
    nextEvents = Promise.resolve([])
    global.window.saferAPI.agent.getSummary = () => { calls += 1; return nextSummary }
    const first = store.refresh()
    const second = store.refresh()
    await Promise.resolve()
    assert.equal(calls, 1, 'refresh re-entry launched a second summary request')
    resolveSummary(summary('protected'))
    await Promise.all([first, second])
    assert.equal(store.loading.value, false)

    process.stdout.write('Agent store refresh behavior passed.\n')
  } finally {
    Module._load = originalLoad
    delete global.window
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
