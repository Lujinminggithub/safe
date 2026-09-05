const { strict: assert } = require('node:assert')
const Module = require('node:module')
const { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-tray-binding-'))
const typescript = require(require.resolve('typescript', {
  paths: [electronRoot, join(root, 'src', 'management')],
}))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileTray() {
  const sourcePath = join(electronRoot, 'main', 'tray.ts')
  const outputPath = join(outputRoot, 'main', 'tray.js')
  mkdirSync(join(outputRoot, 'main'), { recursive: true })
  const result = typescript.transpileModule(readFileSync(sourcePath, 'utf8'), {
    compilerOptions: { module: typescript.ModuleKind.CommonJS, target: typescript.ScriptTarget.ES2022 },
    fileName: sourcePath,
    reportDiagnostics: true,
  })
  const errors = (result.diagnostics || []).filter((diagnostic) => diagnostic.category === typescript.DiagnosticCategory.Error)
  if (errors.length) throw new Error(typescript.formatDiagnostics(errors, { getCanonicalFileName: String, getCurrentDirectory: () => electronRoot, getNewLine: () => '\n' }))
  writeFileSync(outputPath, result.outputText)
}

function fakeWindow(name) {
  const listeners = new Map()
  return {
    name,
    showCount: 0,
    focusCount: 0,
    isMinimized: () => false,
    restore: () => {},
    show() { this.showCount += 1 },
    focus() { this.focusCount += 1 },
    hideCount: 0,
    hide() { this.hideCount += 1 },
    webContents: { isDestroyed: () => false, send: () => {} },
    on: (event, listener) => listeners.set(event, listener),
    emit: (event, payload) => listeners.get(event)?.(payload),
    close() { listeners.get('close')?.({ preventDefault: () => {} }) },
  }
}

function main() {
  compileTray()
  const originalLoad = Module._load
  const trays = []
  let menuTemplate = null
  let appQuitCount = 0
  class FakeTray {
    constructor() { this.listeners = new Map(); this.destroyCount = 0; trays.push(this) }
    setToolTip() {}
    setContextMenu() {}
    on(event, listener) { this.listeners.set(event, listener) }
    popUpContextMenu() {}
    destroy() { this.destroyCount += 1 }
  }
  Module._load = function mockedLoad(request, parent, isMain) {
    if (request === 'electron') {
      return {
        Tray: FakeTray,
        Menu: { buildFromTemplate: (template) => { menuTemplate = template; return {} } },
        nativeImage: { createFromPath: () => ({ isEmpty: () => false, resize() { return this } }) },
        app: { isPackaged: false, getAppPath: () => electronRoot, quit: () => { appQuitCount += 1 } },
        BrowserWindow: class {},
        dialog: { showMessageBox: () => {} },
      }
    }
    return originalLoad.call(this, request, parent, isMain)
  }

  try {
    const trayModule = require(compiledModule('main/tray.ts'))
    const first = fakeWindow('first')
    const second = fakeWindow('second')
    trayModule.createTray(first)
    trayModule.createTray(second)
    assert.equal(trays.length, 1, 'rebinding a window created a second tray instance')
    assert.deepEqual(
      menuTemplate.filter((item) => item.type !== 'separator').map((item) => item.label),
      ['打开主窗口', '系统信息', '关于 PersonalSafer'],
      'tray exposes a user-visible exit or professional policy control',
    )
    assert.equal(appQuitCount, 0, 'creating the tray attempted to quit the application')

    trays[0].listeners.get('double-click')()
    assert.equal(first.showCount, 0, 'tray remained bound to the first window')
    assert.equal(second.showCount, 1, 'tray double-click did not open the recreated window')
    menuTemplate[0].click()
    assert.equal(second.showCount, 2, 'tray menu did not open the recreated window')

    let closePrevented = 0
    second.emit('close', { preventDefault: () => { closePrevented += 1 } })
    assert.equal(closePrevented, 1, 'ordinary window close was not prevented')
    assert.equal(second.hideCount, 1, 'ordinary window close did not hide the window')
    second.emit('session-end')
    assert.equal(second._isQuitting, true, 'session end did not mark the internal quitting state')

    trayModule.quitApp()
    assert.equal(appQuitCount, 0, 'trusted internal quit used app.quit instead of closing the marked window')
    assert.equal(second._isQuitting, true, 'trusted internal quit did not preserve the quitting state')

    trayModule.destroyTray()
    assert.equal(trays[0].destroyCount, 1)
    process.stdout.write('Tray window binding behavior passed.\n')
  } finally {
    Module._load = originalLoad
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

try {
  main()
} catch (error) {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
}
