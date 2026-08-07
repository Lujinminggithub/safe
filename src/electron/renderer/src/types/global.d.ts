interface AgentSummary {
  readonly state: 'protected' | 'protected_offline' | 'attention' | 'repair_required' | 'maintenance'
  readonly message: string
  readonly managementConnected: boolean
  readonly lastSyncAt: string | null
  readonly deviceName: string
  readonly version: string
  readonly eventCount: number
}

interface UserVisibleSecurityEvent {
  readonly id: string
  readonly timestamp: string
  readonly severity: 'info' | 'warning' | 'high' | 'critical'
  readonly title: string
  readonly application: string
  readonly target: string
  readonly outcome: 'observed' | 'blocked' | 'contained' | 'failed'
}

interface UserSecurityAlert {
  readonly title: string
  readonly message: string
  readonly details?: string
  readonly severity: 'info' | 'warning' | 'high' | 'critical'
}

interface ProductAppInfo {
  readonly name: string
  readonly version: string
  readonly platform: string
  readonly arch: string
}

declare global {
  interface Window {
    saferAPI: {
      agent: {
        getSummary: () => Promise<AgentSummary>
        getEvents: (limit?: number) => Promise<UserVisibleSecurityEvent[]>
      }
      security: {
        onAlert: (callback: (alert: UserSecurityAlert) => void) => () => void
      }
      app: {
        getInfo: () => Promise<ProductAppInfo>
        closeWindow: () => void
      }
    }
  }
}

export {}
