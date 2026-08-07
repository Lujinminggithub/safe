const { strict: assert } = require('node:assert')
const Module = require('node:module')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-tray-binding-'))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileTray() {
  const result = spawnSync(process.execPath, [
    compiler,
    join(electronRoot, 'main', 'tray.ts'),
    '--outDir', outputRoot,
    '--module', 'commonjs',
    '--target', 'ES2022',
    '--moduleResolution', 'node',
    '--rootDir', electronRoot,
    '--esModuleInterop',
    '--skipLibCheck',
    '--strict',
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(result.stdout || result.stderr || 'tray compilation failed')
}

function fakeWindow(name) {
  const listeners = new Map()
  return {
    name,
    showCount: 0,
    focusCount: 0,
    show() { this.showCount += 1 },
    focus() { this.focusCount += 1 },
    on: (event, listener) => listeners.set(event, listener),
    close: () => {},
  }
}

function main() {
  compileTray()
  const originalLoad = Module._load
  const trays = []
  let menuTemplate = null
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
        app: { isPackaged: false, getAppPath: () => electronRoot, quit: () => {} },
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

    trays[0].listeners.get('double-click')()
    assert.equal(first.showCount, 0, 'tray remained bound to the first window')
    assert.equal(second.showCount, 1, 'tray double-click did not open the recreated window')
    menuTemplate[0].click()
    assert.equal(second.showCount, 2, 'tray menu did not open the recreated window')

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
