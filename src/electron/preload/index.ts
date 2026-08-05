import { contextBridge, ipcRenderer } from 'electron'

function toIpcDto<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T
}

const api = {
  monitor: {
    getCpu: () => ipcRenderer.invoke('monitor:get-cpu'),
    getMemory: () => ipcRenderer.invoke('monitor:get-memory'),
    getNetwork: () => ipcRenderer.invoke('monitor:get-network'),
    getDisk: () => ipcRenderer.invoke('monitor:get-disk'),
    getRegistryEvents: (limit?: number) => ipcRenderer.invoke('monitor:get-registry-events', limit),
    onStart: (moduleName: string) => ipcRenderer.send('monitor:start', moduleName),
    onStop: (moduleName: string) => ipcRenderer.send('monitor:stop', moduleName),
    onEvent: (callback: (data: any) => void) => {
      ipcRenderer.on('monitor:event', (_event, data) => callback(data))
    },
  },

  edr: {
    getStatus: () => ipcRenderer.invoke('edr:get-status'),
    getFindings: (limit?: number) => ipcRenderer.invoke('edr:get-findings', limit),
    getPolicy: () => ipcRenderer.invoke('edr:get-policy'),
    setPolicy: (policy: any) => ipcRenderer.invoke('edr:set-policy', toIpcDto(policy)),
  },

  security: {
    onAlert: (callback: (alert: any) => void) => {
      const listener = (_event: Electron.IpcRendererEvent, data: any) => callback(data)
      ipcRenderer.on('dlp:alert', listener)
      return () => ipcRenderer.removeListener('dlp:alert', listener)
    },
  },

  app: {
    getInfo: () => ipcRenderer.invoke('app:get-info'),
    closeWindow: () => ipcRenderer.send('app:close-window'),
  },
}

contextBridge.exposeInMainWorld('saferAPI', api)
