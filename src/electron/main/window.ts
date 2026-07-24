import { app, BrowserWindow, dialog, ipcMain, Menu } from 'electron'
import { existsSync } from 'node:fs'
import { join } from 'path'

let mainWindow: BrowserWindow | null = null
let windowControlsRegistered = false

function registerWindowControls(): void {
  if (windowControlsRegistered) return
  windowControlsRegistered = true

  ipcMain.on('window:minimize', (event) => {
    BrowserWindow.fromWebContents(event.sender)?.minimize()
  })
  ipcMain.on('window:close', (event) => {
    BrowserWindow.fromWebContents(event.sender)?.close()
  })
}

export function createMainWindow(): BrowserWindow {
  const icon = app.isPackaged
    ? join(process.resourcesPath, 'assets', 'app-icon.png')
    : join(app.getAppPath(), 'public', 'app-icon.png')
  const rendererEntry = join(__dirname, '..', '..', 'dist', 'index.html')
  registerWindowControls()
  Menu.setApplicationMenu(null)
  mainWindow = new BrowserWindow({
    width: 1200,
    height: 800,
    minWidth: 900,
    minHeight: 600,
    frame: false,
    autoHideMenuBar: true,
    backgroundColor: '#1a1a2e',
    icon,
    show: false,
    webPreferences: {
      preload: join(__dirname, '..', 'preload', 'index.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  })
  mainWindow.setMenu(null)
  mainWindow.setMenuBarVisibility(false)

  let rendererReady = false
  let reloadAttempted = false

  mainWindow.once('ready-to-show', () => {
    rendererReady = true
    mainWindow?.show()
  })
  mainWindow.webContents.on('did-finish-load', () => {
    console.log('[Renderer] page loaded:', mainWindow?.webContents.getURL())
  })
  mainWindow.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL, isMainFrame) => {
    console.error('[Renderer] page load failed:', { errorCode, errorDescription, validatedURL, isMainFrame })
    if (!isMainFrame || reloadAttempted) return
    reloadAttempted = true
    setTimeout(() => {
      if (!mainWindow?.isDestroyed()) void mainWindow.loadFile(rendererEntry)
    }, 500)
  })
  mainWindow.webContents.on('render-process-gone', (_event, details) => {
    console.error('[Renderer] process gone:', details)
    if (!mainWindow?.isDestroyed()) {
      void dialog.showMessageBox(mainWindow, {
        type: 'error',
        title: 'PersonalSafer 页面异常',
        message: '界面渲染进程已停止',
        detail: `原因：${details.reason}，退出代码：${details.exitCode}\n请查看程序 log 目录中的运行日志。`,
      })
    }
  })
  mainWindow.webContents.on('console-message', (_event, level, message, line, sourceId) => {
    if (level >= 2) console.error('[Renderer console]', { level, message, line, sourceId })
  })

  setTimeout(() => {
    if (!rendererReady && mainWindow && !mainWindow.isDestroyed()) {
      console.warn('[Renderer] ready-to-show timeout; showing diagnostic window')
      mainWindow.show()
    }
  }, 8000)

  // 开发模式下加载 Vite 开发服务器
  if (process.env.VITE_DEV_SERVER_URL) {
    void mainWindow.loadURL(process.env.VITE_DEV_SERVER_URL)
  } else {
    if (!existsSync(rendererEntry)) {
      console.error('[Renderer] entry file is missing:', rendererEntry)
    }
    void mainWindow.loadFile(rendererEntry)
  }

  return mainWindow
}

export function getMainWindow(): BrowserWindow | null {
  return mainWindow
}
