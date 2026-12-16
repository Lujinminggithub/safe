import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import type { CleanupRuleId } from './types/global'

if (import.meta.env.DEV && new URLSearchParams(location.search).get('preview') === '1' && !window.saferAPI) {
  const scan = { taskId: 'preview-scan', type: 'quick', state: 'scanning', progress: 62,
    checkedItems: 1240, totalItems: 2000, findings: 0, stage: 'scanning',
    startedAtMs: Date.now() - 45_000, completedAtMs: 0, errorCode: '' }
  window.saferAPI = {
    app: { closeWindow: () => undefined, onNavigate: () => () => undefined },
    security: { onAlert: () => () => undefined },
    agent: {
      getSummary: async () => ({ state: 'protected', message: '所有核心防护均正常运行', managementConnected: true,
        lastSyncAt: new Date().toISOString(), deviceName: 'DESKTOP-SECURE', version: '1.0.0.14', eventCount: 3 }),
      getEvents: async () => [], getScans: async () => [scan], startScan: async () => scan,
      pauseScan: async () => ({ ...scan, state: 'paused' }), resumeScan: async () => scan,
      cancelScan: async () => ({ ...scan, state: 'cancelled' }),
      scanCleanup: async ({ ruleIds }: { ruleIds: CleanupRuleId[] }) => ({ planId: 'cleanup-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', digest: 'a'.repeat(64),
        createdAtMs: Date.now(), expiresAtMs: Date.now() + 600000, totalFiles: 842, totalBytes: 1.7 * 1024 ** 3,
        rules: ruleIds.map((id) => ({ id, label: id, files: 100, bytes: 340 * 1024 ** 2, skipped: 0 })) }),
      executeCleanup: async ({ planId }: { planId: string }) => ({ planId, deletedFiles: 820, deletedDirectories: 45,
        releasedBytes: 1.65 * 1024 ** 3, skippedItems: 22, failedItems: 0, errors: [] }),
      cancelCleanup: async () => ({ cancelled: true }),
      getComputerInfo: async () => ({ deviceName: 'DESKTOP-SECURE', windowsVersion: 'Windows 11 专业版', cpuPercent: 18,
        memory: { totalBytes: 32 * 1024 ** 3, usedBytes: 12 * 1024 ** 3 },
        disks: [{ name: 'C:', totalBytes: 1024 ** 4, freeBytes: 640 * 1024 ** 3 }],
        network: [{ name: '以太网', inBytesPerSec: 320000, outBytesPerSec: 85000, addresses: ['192.168.1.18'] }],
        uptimeSeconds: 18640, agentVersion: '1.0.0.14', managementConnected: true, lastSyncAt: new Date().toISOString() }),
    },
  } as unknown as Window['saferAPI']
}

const app = createApp(App)
app.use(createPinia())
app.mount('#app')
