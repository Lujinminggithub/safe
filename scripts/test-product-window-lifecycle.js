const { strict: assert } = require('node:assert')
const { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-window-lifecycle-'))
const typescript = require(require.resolve('typescript', {
  paths: [electronRoot, join(root, 'src', 'management')],
}))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileModules() {
  for (const relativePath of [
    join('main', 'modules', 'product_window_lifecycle.ts'),
    join('main', 'modules', 'security_alert_bridge.ts'),
    join('shared', 'user_visible_text.ts'),
    join('shared', 'edr_capabilities.ts'),
  ]) {
    const sourcePath = join(electronRoot, relativePath)
    const outputPath = join(outputRoot, relativePath.replace(/\.ts$/u, '.js'))
    mkdirSync(join(outputPath, '..'), { recursive: true })
    const result = typescript.transpileModule(readFileSync(sourcePath, 'utf8'), {
      compilerOptions: { module: typescript.ModuleKind.CommonJS, target: typescript.ScriptTarget.ES2022 },
      fileName: sourcePath,
      reportDiagnostics: true,
    })
    const errors = (result.diagnostics || []).filter((diagnostic) => diagnostic.category === typescript.DiagnosticCategory.Error)
    if (errors.length) throw new Error(typescript.formatDiagnostics(errors, { getCanonicalFileName: String, getCurrentDirectory: () => electronRoot, getNewLine: () => '\n' }))
    writeFileSync(outputPath, result.outputText)
  }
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
  assert.equal(second._isQuitting, true, 'trusted lifecycle quit did not mark the window as quitting')
  assert.equal(bridges[1].stopCount, 1, 'quit did not stop the current bridge')
  await bridges[1].pollNow()
  assert.equal(second.sent.length, 1, 'bridge sent an event after quit')

  process.stdout.write('Product window lifecycle behavior passed.\n')
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exitCode = 1
}).finally(() => rmSync(outputRoot, { recursive: true, force: true }))
