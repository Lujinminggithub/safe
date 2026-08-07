const { strict: assert } = require('node:assert')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-window-lifecycle-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileModules() {
  const result = spawnSync(process.execPath, [
    compiler,
    join(electronRoot, 'main', 'modules', 'product_window_lifecycle.ts'),
    join(electronRoot, 'main', 'modules', 'security_alert_bridge.ts'),
    '--outDir', outputRoot,
    '--module', 'commonjs',
    '--target', 'ES2022',
    '--moduleResolution', 'node',
    '--rootDir', electronRoot,
    '--esModuleInterop',
    '--skipLibCheck',
    '--strict',
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stdout || result.stderr || 'window lifecycle compilation failed')
}

function event(id) {
  return {
    id,
    timestamp: '2026-08-08T00:00:00.000Z',
    severity: 'warning',
    title: 'Security activity',
    application: 'example.exe',
    target: 'C:\\Users\\Public\\report.docx',
    outcome: 'blocked',
  }
}

function createFakeWindow(name) {
  const listeners = new Map()
  const webListeners = new Map()
  const window = {
    name,
    destroyed: false,
    sent: [],
    once: (eventName, listener) => listeners.set(eventName, listener),
    emitClosed: () => listeners.get('closed')?.(),
    isDestroyed() { return this.destroyed },
    webContents: {
      once: (eventName, listener) => webListeners.set(eventName, listener),
      emitLoaded: () => webListeners.get('did-finish-load')?.(),
      isDestroyed: () => false,
      send: (channel, payload) => window.sent.push([channel, payload]),
    },
  }
  return window
}

async function main() {
  compileModules()
  const { ProductWindowLifecycle } = require(compiledModule('main/modules/product_window_lifecycle.ts'))
  const { SecurityAlertBridge } = require(compiledModule('main/modules/security_alert_bridge.ts'))
  const windows = []
  const bridges = []
  const trayBindings = []
  const loadedWindows = []
  let brokerEvents = [event('history')]

  const lifecycle = new ProductWindowLifecycle({
    createWindow: () => {
      const window = createFakeWindow(`window-${windows.length + 1}`)
      windows.push(window)
      return window
    },
    createAlertBridge: (window) => {
      const bridge = new SecurityAlertBridge({
        requestEvents: async () => brokerEvents,
        getTarget: () => window.isDestroyed() || window.webContents.isDestroyed()
          ? null
          : { send: (channel, payload) => window.webContents.send(channel, payload) },
        setInterval: () => ({ timer: window.name }),
        clearInterval: () => {},
      })
      const tracked = {
        startCount: 0,
        stopCount: 0,
        start: () => { tracked.startCount += 1; bridge.start() },
        stop: () => { tracked.stopCount += 1; bridge.stop() },
        pollNow: () => bridge.pollNow(),
      }
      bridges.push(tracked)
      return tracked
    },
    bindTray: (window) => trayBindings.push(window.name),
    onWindowLoaded: (window) => loadedWindows.push(window.name),
  })

  const first = lifecycle.create()
  assert.equal(first, windows[0])
  assert.deepEqual(trayBindings, ['window-1'])
  first.webContents.emitLoaded()
  await bridges[0].pollNow()
  assert.equal(bridges[0].startCount, 1)
  assert.deepEqual(loadedWindows, ['window-1'])
  assert.equal(first.sent.length, 0, 'first window replayed historical events')

  brokerEvents = [...brokerEvents, event('first-new')]
  await bridges[0].pollNow()
  assert.equal(first.sent.length, 1, 'first loaded window did not receive a new alert')

  first.destroyed = true
  const second = lifecycle.activate(false)
  assert.equal(second, windows[1])
  assert.deepEqual(trayBindings, ['window-1', 'window-2'])
  assert.equal(bridges[1].startCount, 0, 'second bridge started before its renderer loaded')

  first.emitClosed()
  assert.equal(bridges[0].stopCount, 1, 'closing the first window did not stop its bridge')
  assert.equal(bridges[1].stopCount, 0, 'late first-window close stopped the second bridge')

  second.webContents.emitLoaded()
  await bridges[1].pollNow()
  assert.equal(bridges[1].startCount, 1)
  assert.deepEqual(loadedWindows, ['window-1', 'window-2'])
  assert.equal(second.sent.length, 0, 'second window replayed events from the first lifecycle')

  brokerEvents = [...brokerEvents, event('second-new')]
  await bridges[1].pollNow()
  assert.equal(first.sent.length, 1, 'new event was sent back to the destroyed first window')
  assert.equal(second.sent.length, 1, 'new event was not sent to the recreated window')

  assert.equal(lifecycle.activate(true), null, 'activate created a duplicate while a window exists')
  lifecycle.quit()
  assert.equal(bridges[1].stopCount, 1, 'quit did not stop the current bridge')
  await bridges[1].pollNow()
  assert.equal(second.sent.length, 1, 'bridge sent an event after quit')

  process.stdout.write('Product window lifecycle behavior passed.\n')
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exitCode = 1
}).finally(() => rmSync(outputRoot, { recursive: true, force: true }))
