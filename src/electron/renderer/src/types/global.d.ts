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

interface MalwareScanView {
  readonly taskId: string
  readonly type: 'quick' | 'custom' | 'full' | 'incremental'
  readonly state: 'queued' | 'enumerating' | 'scanning' | 'paused' | 'completed' | 'cancelled' | 'failed'
  readonly progress: number | null
  readonly displayProgress: number
  readonly progressKind: 'estimated' | 'exact'
  readonly checkedItems: number
  readonly totalItems: number | null
  readonly findings: number
  readonly quarantinedCount: number
  readonly quarantineFailedCount: number
  readonly stage: 'queued' | 'counting' | 'scanning' | 'paused' | 'completed' | 'failed' | 'cancelled'
  readonly startedAtMs: number
  readonly completedAtMs: number
  readonly errorCode: string
}

interface MalwareScanFinding {
  readonly id: string
  readonly scanTaskId: string
  readonly detectedAtMs: number
  readonly filePath: string
  readonly sha256: string
  readonly size: string
  readonly engine: string
  readonly threatName: string
  readonly verdict: 'suspicious' | 'malicious'
  readonly status: 'recorded' | 'quarantined' | 'quarantine_failed' | 'restored' | 'deleted'
  readonly quarantineRecordId: string
  readonly dispositionAtMs: number
  readonly errorCode: string
  readonly reviewedAtMs: number
}

interface ComputerInformationView {
  readonly deviceName: string
  readonly windowsVersion: string
  readonly agentVersion: string
  readonly cpuPercent: number
  readonly memory: { readonly usedBytes: number; readonly totalBytes: number }
  readonly disks: ReadonlyArray<{ readonly name: string; readonly freeBytes: number; readonly totalBytes: number }>
  readonly network: ReadonlyArray<{
    readonly name: string
    readonly addresses: readonly string[]
    readonly inBytesPerSec: number
    readonly outBytesPerSec: number
  }>
  readonly uptimeSeconds: number
  readonly managementConnected: boolean
  readonly lastSyncAt: string | null
}

interface ProductAppInfo {
  readonly name: string
  readonly version: string
  readonly platform: string
  readonly arch: string
}

interface ImTextStatusView {
  readonly sessions: ReadonlyArray<{ readonly sessionId: number; readonly adapters: ReadonlyArray<{
    readonly adapterId: string; readonly state: 'active' | 'audit_only' | 'unsupported' | 'degraded' | 'disabled'
    readonly architecture: 'x86' | 'x64' | 'arm64'; readonly policyGeneration: number
    readonly lastProbeAt: string; readonly lastErrorCode: string | null
  }> }>
  readonly auditCount: number
  readonly supervisor: { readonly state: 'active' | 'degraded' | 'unsupported' | 'maintenance'
    readonly sessionId: number; readonly processId: number; readonly restartCount: number; readonly errorCode: string | null }
}

export type CleanupRuleId = 'user-temp' | 'windows-temp' | 'go-build' | 'npm-cache' | 'vscode-cache'

export interface CleanupRuleSummary {
  readonly id: CleanupRuleId
  readonly label: string
  readonly files: number
  readonly bytes: number
  readonly skipped: number
}

export interface CleanupPlanView {
  readonly planId: string
  readonly digest: string
  readonly createdAtMs: number
  readonly expiresAtMs: number
  readonly totalFiles: number
  readonly totalBytes: number
  readonly rules: CleanupRuleSummary[]
}

export interface CleanupExecutionView {
  readonly planId: string
  readonly deletedFiles: number
  readonly deletedDirectories: number
  readonly releasedBytes: number
  readonly skippedItems: number
  readonly failedItems: number
  readonly errors: string[]
}

declare global {
  interface Window {
    saferAPI: {
      agent: {
        getSummary: () => Promise<AgentSummary>
        getEvents: (limit?: number) => Promise<UserVisibleSecurityEvent[]>
        getComputerInfo: () => Promise<ComputerInformationView>
        getScans: () => Promise<MalwareScanView[]>
        startScan: (type: 'quick' | 'full') => Promise<MalwareScanView>
        pauseScan: (taskId: string) => Promise<MalwareScanView>
        resumeScan: (taskId: string) => Promise<MalwareScanView>
        cancelScan: (taskId: string) => Promise<MalwareScanView>
        getScanFindings: (query?: { scanTaskId?: string; verdict?: MalwareScanFinding['verdict'];
          status?: MalwareScanFinding['status']; limit?: number; offset?: number }) =>
          Promise<{ items: MalwareScanFinding[]; total: number }>
        reviewFinding: (findingId: string) => Promise<MalwareScanFinding>
        restoreFinding: (findingId: string) => Promise<MalwareScanFinding>
        deleteFinding: (findingId: string) => Promise<MalwareScanFinding>
        scanCleanup: (request: { ruleIds: CleanupRuleId[]; operationId: string }) => Promise<CleanupPlanView>
        executeCleanup: (request: { planId: string; digest: string; operationId: string }) => Promise<CleanupExecutionView>
        cancelCleanup: (operationId: string) => Promise<{ cancelled: boolean }>
      }
      security: {
        onAlert: (callback: (alert: UserSecurityAlert) => void) => () => void
      }
      dlp: { getImTextStatus: () => Promise<ImTextStatusView> }
      app: {
        getInfo: () => Promise<ProductAppInfo>
        closeWindow: () => void
        onNavigate: (callback: (view: 'device') => void) => () => void
      }
    }
  }
}

export {}
