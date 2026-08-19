import { Tray, Menu, nativeImage, app, BrowserWindow, dialog } from 'electron'
import { join } from 'node:path'

let tray: Tray | null = null
let mainWindow: BrowserWindow | null = null

export function setMainWindow(win: BrowserWindow): void {
  mainWindow = win
}

function showMainWindow(): void {
  if (!mainWindow) return
  mainWindow.show()
  if (mainWindow.isMinimized()) mainWindow.restore()
  mainWindow.focus()
}

function showSystemInformation(): void {
  showMainWindow()
  const window = mainWindow
  if (window && !window.webContents.isDestroyed()) {
    window.webContents.send('app:navigate', 'device')
  }
}

function bindWindowClose(window: BrowserWindow): void {
  window.on('session-end', () => {
    ;(window as any)._isQuitting = true
  })
  window.on('close', (event) => {
    if (!(window as any)._isQuitting) {
      event.preventDefault()
      window.hide()
    }
  })
}

function loadTrayIcon(): Electron.NativeImage {
  const assetDirectory = app.isPackaged
    ? join(process.resourcesPath, 'assets')
    : join(app.getAppPath(), 'build')
  const candidates = [join(assetDirectory, 'icon.png'), join(assetDirectory, 'icon.ico')]

  for (const iconPath of candidates) {
    const icon = nativeImage.createFromPath(iconPath)
    if (!icon.isEmpty()) return icon.resize({ width: 16, height: 16, quality: 'best' })
  }

  throw new Error(`Tray icon is missing from ${assetDirectory}`)
}

export function createTray(window: BrowserWindow): void {
  mainWindow = window
  bindWindowClose(window)
  if (tray) return

  tray = new Tray(loadTrayIcon())
  tray.setToolTip('PersonalSafer')

  const contextMenu = Menu.buildFromTemplate([
    { label: '打开主窗口', click: showMainWindow },
    { label: '系统信息', click: showSystemInformation },
    { type: 'separator' },
    {
      label: '关于 PersonalSafer',
      click: () => {
        void dialog.showMessageBox({
          type: 'info',
          title: '关于',
          message: 'PersonalSafer',
          detail: '终端安全客户端 v1.0.0.12\n\nCopyright 2026 PersonalSafer Team',
        })
      },
    },
  ])

  tray.setContextMenu(contextMenu)
  tray.on('double-click', showMainWindow)
  tray.on('right-click', () => tray?.popUpContextMenu(contextMenu))
}

export function quitApp(): void {
  if (mainWindow) {
    ;(mainWindow as any)._isQuitting = true
    mainWindow.close()
  } else {
    app.quit()
  }
}

export function destroyTray(): void {
  tray?.destroy()
  tray = null
  mainWindow = null
}
