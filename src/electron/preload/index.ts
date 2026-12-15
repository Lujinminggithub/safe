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
    getComputerInfo: () => ipcRenderer.invoke('agent:get-computer-info'),
    getScans: () => ipcRenderer.invoke('agent:get-scans'),
    startScan: (type: 'quick' | 'full') => ipcRenderer.invoke('agent:start-scan', type),
    pauseScan: (taskId: string) => ipcRenderer.invoke('agent:pause-scan', taskId),
    resumeScan: (taskId: string) => ipcRenderer.invoke('agent:resume-scan', taskId),
    cancelScan: (taskId: string) => ipcRenderer.invoke('agent:cancel-scan', taskId),
    getScanFindings: (query?: unknown) => ipcRenderer.invoke('agent:get-scan-findings', query),
    reviewFinding: (findingId: string) => ipcRenderer.invoke('agent:review-finding', findingId),
    restoreFinding: (findingId: string) => ipcRenderer.invoke('agent:restore-finding', findingId),
    deleteFinding: (findingId: string) => ipcRenderer.invoke('agent:delete-finding', findingId),
    scanCleanup: (request: { ruleIds: string[]; operationId: string }) => ipcRenderer.invoke('cleanup:scan', request),
    executeCleanup: (request: { planId: string; digest: string; operationId: string }) => ipcRenderer.invoke('cleanup:execute', request),
    cancelCleanup: (operationId: string) => ipcRenderer.invoke('cleanup:cancel', operationId),
  },

  dlp: {
    getImTextStatus: () => ipcRenderer.invoke('dlp:get-im-text-status'),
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
    onNavigate: (callback: (view: 'device') => void) => {
      const listener = (_event: Electron.IpcRendererEvent, view: 'device') => callback(view)
      ipcRenderer.on('app:navigate', listener)
      return () => ipcRenderer.removeListener('app:navigate', listener)
    },
  },
}

contextBridge.exposeInMainWorld('saferAPI', api)
