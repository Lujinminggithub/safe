import { Tray, Menu, nativeImage, app, BrowserWindow, dialog } from 'electron'
import { join } from 'path'

let tray: Tray | null = null
let mainWindow: BrowserWindow | null = null

export function setMainWindow(win: BrowserWindow): void {
  mainWindow = win
}

function showMainWindow(): void {
  if (!mainWindow) return
  mainWindow.show()
  mainWindow.focus()
}

function bindWindowClose(window: BrowserWindow): void {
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

  // 创建托盘图标
  tray = new Tray(loadTrayIcon())
  tray.setToolTip('PersonalSafer - 个人PC安全管理')

  // 托盘菜单
  const contextMenu = Menu.buildFromTemplate([
    {
      label: '打开主窗口',
      click: showMainWindow,
    },
    { type: 'separator' },
    {
      label: '系统监控',
      click: () => {
        showMainWindow()
      }
    },
    {
      label: 'DLP 状态',
      click: showMainWindow,
    },
    {
      label: '审计日志',
      click: showMainWindow,
    },
    { type: 'separator' },
    {
      label: '关于 PersonalSafer',
      click: () => {
        dialog.showMessageBox({
          type: 'info',
          title: '关于',
          message: 'PersonalSafer',
          detail: '个人PC安全管理客户端 v1.0.0.1\n\n© 2026 PersonalSafer Team'
        })
      }
    },
    {
      label: '退出',
      click: () => {
        // 彻底退出应用：先标记退出，避免 close 被 preventDefault 拦截导致进程残留
        if (mainWindow) {
          ;(mainWindow as any)._isQuitting = true
        }
        tray?.destroy()
        tray = null
        app.quit()
      }
    }
  ])

  tray.setContextMenu(contextMenu)

  // 双击托盘图标显示窗口
  tray.on('double-click', () => {
    showMainWindow()
  })

  // 右键点击托盘图标显示菜单
  tray.on('right-click', () => {
    tray?.popUpContextMenu(contextMenu)
  })
}

// 标记窗口即将退出（通过托盘菜单的"退出"选项）
export function quitApp(): void {
  if (mainWindow) {
    ;(mainWindow as any)._isQuitting = true
    mainWindow.close()
  } else {
    app.quit()
  }
}

// 清理托盘
export function destroyTray(): void {
  if (tray) {
    tray.destroy()
    tray = null
  }
  mainWindow = null
}
