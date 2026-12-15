import { app, BrowserWindow } from 'electron'
import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { registerProductHandlers } from './ipc/product_handler_registry'
import { flushEventPersistence, initializeEventPersistence } from './modules/dlp_events'
import { parseDeliverySelfCheckArgs, runInstalledDeliverySelfCheck } from './modules/delivery_self_check'
import { initLogger } from './modules/logger'
import { flushQuarantineCatalog, initializeQuarantineCatalog } from './modules/quarantine_catalog'
import { getAddon, isAddonLoaded } from './modules/native_loader'
import { parseSelfCheckArgs, runInstalledProxySelfCheck } from './modules/proxy_self_check'
import { parseProtectionMaintenanceArgs, runProtectionMaintenance } from './modules/protection_maintenance'
import { isSystemBrokerMode, startSystemBroker, stopSystemBroker } from './modules/system_broker'
import { requestBroker } from './modules/broker_client'
import { SecurityAlertBridge } from './modules/security_alert_bridge'
import { showDlpTip } from './modules/dlp_tip'
import { ProductWindowLifecycle } from './modules/product_window_lifecycle'
import { createTray } from './tray'
import { createMainWindow } from './window'
import { startImSessionAgentFromFile, type ImTextAgentRuntime } from './im_agent_entry'

const selfCheckArgs = parseSelfCheckArgs()
const deliverySelfCheckArgs = parseDeliverySelfCheckArgs()
const protectionMaintenanceArgs = parseProtectionMaintenanceArgs()
const systemBrokerMode = isSystemBrokerMode()
const uiAutostartMode = process.argv.includes('--ui-autostart')
const imSessionBootstrapFile = process.argv.find(value => value.startsWith('--im-session-bootstrap-file='))
  ?.slice('--im-session-bootstrap-file='.length).replace(/^"|"$/gu, '') || ''
const imSessionAgentMode = imSessionBootstrapFile.length > 0
let productWindowLifecycle: ProductWindowLifecycle<BrowserWindow> | null = null
let imSessionRuntime: ImTextAgentRuntime | null = null

function installDriverCert(): void {
  try {
    const certPath = join(process.resourcesPath, 'driver', 'PersonalSafer-Test.cer')
    if (!existsSync(certPath)) {
      return
    }

    for (const store of ['Root', 'TrustedPublisher']) {
      try {
        execFileSync('certutil', ['-addstore', '-f', store, certPath], { stdio: 'ignore' })
      } catch {
        // Ignore duplicate or non-fatal import failures.
      }
    }

    console.log('[AutoLoad] driver test certificate installed')
  } catch (error: any) {
    console.warn('[AutoLoad] install driver certificate failed:', error?.message || error)
  }
}

const DRIVER_AUTOLOAD_RETRY_DELAY_MS = 5_000
const DRIVER_AUTOLOAD_MAX_ATTEMPTS = 12

async function autoLoadDriver(attempt = 1): Promise<void> {
  if (!app.isPackaged) {
    return
  }

  try {
    const addon = getAddon()
    if (!addon || !isAddonLoaded()) {
      return
    }

    const result = await requestBroker('driver.load')
    if (result?.success) {
      const connected = !!addon.dlp.kernel_comm?.connect?.()
      if (!connected) {
        console.error('[AutoLoad] driver is loaded but the device connection failed')
        return
      }
      console.log(`[AutoLoad] driver loaded${result.alreadyRunning ? ' (already running)' : ''}`)
    } else console.warn('[AutoLoad] driver load failed:', result?.error)
  } catch (error: any) {
    if (error?.message === 'BROKER_RUNTIME_INITIALIZING' && attempt < DRIVER_AUTOLOAD_MAX_ATTEMPTS) {
      setTimeout(() => void autoLoadDriver(attempt + 1), DRIVER_AUTOLOAD_RETRY_DELAY_MS)
      return
    }
    console.warn('[AutoLoad] driver autoload failed:', error?.message || error)
  }
}

const gotTheLock = (selfCheckArgs.enabled || deliverySelfCheckArgs.enabled || protectionMaintenanceArgs.enabled ||
  systemBrokerMode || imSessionAgentMode)
  ? true
  : app.requestSingleInstanceLock()
if (!gotTheLock) {
  app.quit()
}

process.on('uncaughtException', (error: any) => {
  try {
    console.error('[FATAL] uncaught exception:', error?.stack || error?.message || error)
  } catch {
    // Ignore secondary logging failures.
  }
})

process.on('unhandledRejection', (reason: any) => {
  try {
    console.error('[FATAL] unhandled rejection:', reason)
  } catch {
    // Ignore secondary logging failures.
  }
})

app.on('before-quit', () => {
  productWindowLifecycle?.quit()
  productWindowLifecycle = null
  BrowserWindow.getAllWindows().forEach((window) => {
    ;(window as any)._isQuitting = true
  })
  try {
    flushEventPersistence()
  } catch {
    // Ignore persistence flush failures on shutdown.
  }
  try {
    flushQuarantineCatalog()
  } catch {
    // Ignore catalog flush failures during shutdown.
  }
  if (systemBrokerMode) void stopSystemBroker()
  if (imSessionRuntime) void imSessionRuntime.stop()
})

if (gotTheLock) {
  app.on('second-instance', () => {
    const windows = BrowserWindow.getAllWindows()
    if (windows.length === 0) {
      return
    }
    const mainWindow = windows[0]
    if (!mainWindow.isVisible()) {
      mainWindow.show()
    }
    if (mainWindow.isMinimized()) {
      mainWindow.restore()
    }
    mainWindow.moveTop()
    mainWindow.focus()
  })

  app.whenReady().then(() => {
    initLogger()
    if (imSessionAgentMode) {
      void startImSessionAgentFromFile(imSessionBootstrapFile).then((runtime) => {
        imSessionRuntime = runtime
      }).catch((error) => {
        console.error('[IM] session agent startup failed:', error)
        app.exit(1)
      })
      return
    }
    if (!uiAutostartMode) {
      initializeQuarantineCatalog()
      initializeEventPersistence()
    }

    if (systemBrokerMode) {
      void startSystemBroker().catch((error) => {
        console.error('[SystemBroker] fatal startup error:', error)
        app.exit(1)
      })
      return
    }

    if (selfCheckArgs.enabled) {
      void runInstalledProxySelfCheck(selfCheckArgs.outDir).then((exitCode) => {
        console.log(`[SelfCheck] output directory: ${selfCheckArgs.outDir}`)
        app.exit(exitCode)
      })
      return
    }

    if (deliverySelfCheckArgs.enabled) {
      void runInstalledDeliverySelfCheck(deliverySelfCheckArgs.outDir).then((exitCode) => {
        console.log(`[DeliverySelfCheck] output directory: ${deliverySelfCheckArgs.outDir}`)
        app.exit(exitCode)
      })
      return
    }

    if (protectionMaintenanceArgs.enabled) {
      installDriverCert()
      void runProtectionMaintenance(protectionMaintenanceArgs).then((exitCode) => {
        console.log(`[ProtectionMaintenance] output directory: ${protectionMaintenanceArgs.outDir}`)
        app.exit(exitCode)
      })
      return
    }

    registerProductHandlers()

    productWindowLifecycle = new ProductWindowLifecycle({
      createWindow: createMainWindow,
      createAlertBridge: (window) => new SecurityAlertBridge({
        requestEvents: () => requestBroker('agent.events', { limit: 200 }),
        requestScans: () => requestBroker('malware.scan.tasks'),
        showNotice: (notice) => showDlpTip(notice),
        getTarget: () => {
          if (window.isDestroyed() || window.webContents.isDestroyed()) return null
          return { send: (channel, alert) => window.webContents.send(channel, alert) }
        },
      }),
      bindTray: (window) => {
        try {
          createTray(window)
        } catch (error) {
          console.error('[Tray] create tray failed:', error)
        }
      },
      onWindowLoaded: () => {
        setTimeout(() => {
          void autoLoadDriver()
        }, 0)
      },
    })
    productWindowLifecycle.create()

    setTimeout(() => {
      if (uiAutostartMode) {
        initializeQuarantineCatalog()
        initializeEventPersistence()
      }
      if (app.isPackaged) {
        const registration = getAddon()?.client_autostart?.register?.({
          executablePath: process.execPath,
          arguments: '--ui-autostart',
        })
        if (registration && !registration.success) {
          console.warn(`[AutoStart] client task registration failed. win32=${registration.win32Error}`)
        }
      }
    }, 0)

    app.on('activate', () => {
      productWindowLifecycle?.activate(BrowserWindow.getAllWindows().length > 0)
    })
  })
}

app.on('window-all-closed', () => {
  if (systemBrokerMode || imSessionAgentMode) return
  if (process.platform !== 'darwin') {
    app.quit()
  }
})
