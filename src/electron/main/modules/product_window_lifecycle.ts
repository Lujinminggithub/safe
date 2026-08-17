export interface ProductAlertBridge {
  start: () => void
  stop: () => void
}

export interface ProductWindow {
  _isQuitting?: boolean
  once: (event: 'closed', listener: () => void) => unknown
  isDestroyed: () => boolean
  webContents: {
    once: (event: 'did-finish-load', listener: () => void) => unknown
    isDestroyed: () => boolean
    send: (channel: string, payload: unknown) => void
  }
}

export interface ProductWindowLifecycleDependencies<TWindow extends ProductWindow> {
  createWindow: () => TWindow
  createAlertBridge: (window: TWindow) => ProductAlertBridge
  bindTray: (window: TWindow) => void
  onWindowLoaded?: (window: TWindow) => void
}

interface WindowEntry<TWindow extends ProductWindow> {
  window: TWindow
  bridge: ProductAlertBridge
  stopped: boolean
}

export class ProductWindowLifecycle<TWindow extends ProductWindow> {
  private active: WindowEntry<TWindow> | null = null
  private readonly entries = new Set<WindowEntry<TWindow>>()

  constructor(private readonly dependencies: ProductWindowLifecycleDependencies<TWindow>) {}

  create(): TWindow {
    const window = this.dependencies.createWindow()
    const entry: WindowEntry<TWindow> = {
      window,
      bridge: this.dependencies.createAlertBridge(window),
      stopped: false,
    }
    this.entries.add(entry)
    this.active = entry
    this.dependencies.bindTray(window)

    window.webContents.once('did-finish-load', () => {
      if (entry.stopped || this.active !== entry || window.isDestroyed() || window.webContents.isDestroyed()) return
      entry.bridge.start()
      this.dependencies.onWindowLoaded?.(window)
    })
    window.once('closed', () => {
      this.stopEntry(entry)
      if (this.active === entry) this.active = null
    })
    return window
  }

  activate(hasOpenWindows: boolean): TWindow | null {
    return hasOpenWindows ? null : this.create()
  }

  quit(): void {
    for (const entry of [...this.entries]) {
      entry.window._isQuitting = true
      this.stopEntry(entry)
    }
    this.active = null
  }

  private stopEntry(entry: WindowEntry<TWindow>): void {
    if (entry.stopped) return
    entry.stopped = true
    entry.bridge.stop()
    this.entries.delete(entry)
  }
}
