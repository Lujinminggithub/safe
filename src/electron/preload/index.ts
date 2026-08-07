import { contextBridge, ipcRenderer } from 'electron'

interface UserSecurityAlert {
  title: string
  message: string
  details?: string
  severity: 'info' | 'warning' | 'high' | 'critical'
}

const api = {
  agent: {
    getSummary: () => ipcRenderer.invoke('agent:get-summary'),
    getEvents: (limit?: number) => ipcRenderer.invoke('agent:get-events', limit),
  },

  security: {
    onAlert: (callback: (alert: UserSecurityAlert) => void) => {
      const listener = (_event: Electron.IpcRendererEvent, data: UserSecurityAlert) => callback(data)
      ipcRenderer.on('security:alert', listener)
      return () => ipcRenderer.removeListener('security:alert', listener)
    },
  },

  app: {
    getInfo: () => ipcRenderer.invoke('app:get-info'),
    closeWindow: () => ipcRenderer.send('app:close-window'),
  },
}

contextBridge.exposeInMainWorld('saferAPI', api)
