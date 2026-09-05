import { sanitizeUserVisibleText } from '../../shared/user_visible_text'

export interface UserSecurityAlert {
  title: string
  message: string
  severity: 'info' | 'warning' | 'high' | 'critical'
}

export interface SecurityAlertTarget {
  send: (channel: 'security:alert', alert: UserSecurityAlert) => void
}

export interface SecurityAlertBridgeDependencies {
  requestEvents: () => Promise<unknown>
  requestScans?: () => Promise<unknown>
  showNotice?: (notice: { title: string; message: string; durationSeconds: number }) => void
  getTarget: () => SecurityAlertTarget | null
  setInterval?: (callback: () => void, intervalMs: number) => unknown
  clearInterval?: (timer: unknown) => void
  intervalMs?: number
  maxSeenIds?: number
  now?: () => number
  semanticCooldownMs?: number
}

interface AlertEvent {
  id: string
  severity: UserSecurityAlert['severity']
  application: string
  target: string
  outcome: 'observed' | 'blocked' | 'contained' | 'failed'
}

interface ScanNoticeState {
  taskId: string
  state: string
  findings: number
  quarantinedCount: number
  quarantineFailedCount: number
}

const DEFAULT_INTERVAL_MS = 5_000
const DEFAULT_MAX_SEEN_IDS = 1_024
const DEFAULT_SEMANTIC_COOLDOWN_MS = 30_000

function ownString(record: unknown, key: string): string | null {
  if (typeof record !== 'object' || record === null || Array.isArray(record)) return null
  try {
    const descriptor = Object.getOwnPropertyDescriptor(record, key)
    return descriptor && 'value' in descriptor && typeof descriptor.value === 'string'
      ? descriptor.value
      : null
  } catch {
    return null
  }
}

function displayText(value: string | null, fallback: string, maxLength: number): string {
  return sanitizeUserVisibleText(value, maxLength) ?? fallback
}

function readEvent(input: unknown): AlertEvent | null {
  const id = ownString(input, 'id')
  const severity = ownString(input, 'severity')
  const outcome = ownString(input, 'outcome')
  if (!id || id.length > 256 ||
      !['info', 'warning', 'high', 'critical'].includes(severity || '') ||
      !['observed', 'blocked', 'contained', 'failed'].includes(outcome || '')) return null
  return {
    id,
    severity: severity as AlertEvent['severity'],
    application: displayText(ownString(input, 'application'), '未知应用', 128),
    target: displayText(ownString(input, 'target'), '当前设备', 512),
    outcome: outcome as AlertEvent['outcome'],
  }
}

function shouldAlert(event: AlertEvent): boolean {
  return event.outcome !== 'observed'
}

function readScan(input: unknown): ScanNoticeState | null {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return null
  const value = input as Record<string, unknown>
  const taskId = typeof value.taskId === 'string' ? value.taskId : ''
  const state = typeof value.state === 'string' ? value.state : ''
  if (!/^scan-[A-Za-z0-9-]{1,123}$/u.test(taskId) || !state) return null
  const count = (key: string) => Number.isSafeInteger(value[key]) ? Math.max(0, Number(value[key])) : 0
  return { taskId, state, findings: count('findings'), quarantinedCount: count('quarantinedCount'),
    quarantineFailedCount: count('quarantineFailedCount') }
}

export function createUserSecurityAlert(event: AlertEvent): UserSecurityAlert {
  switch (event.outcome) {
    case 'blocked':
      return {
        title: '已阻止风险操作',
        message: `已阻止 ${event.application} 的风险操作。目标：${event.target}`,
        severity: event.severity,
      }
    case 'contained':
      return {
        title: '已完成安全处置',
        message: `已隔离 ${event.application} 的风险操作。目标：${event.target}`,
        severity: event.severity,
      }
    case 'failed':
      return {
        title: '安全处置需要关注',
        message: `安全处置未完成，请检查设备状态。应用：${event.application}`,
        severity: event.severity,
      }
    default:
      return {
        title: '检测到高风险活动',
        message: `检测到需要关注的高风险活动。应用：${event.application}，目标：${event.target}`,
        severity: event.severity,
      }
  }
}

export class SecurityAlertBridge {
  private readonly seenIds = new Set<string>()
  private readonly seenOrder: string[] = []
  private readonly intervalMs: number
  private readonly maxSeenIds: number
  private readonly schedule: (callback: () => void, intervalMs: number) => unknown
  private readonly cancel: (timer: unknown) => void
  private readonly now: () => number
  private readonly semanticCooldownMs: number
  private readonly semanticAlerts = new Map<string, number>()
  private readonly scanStates = new Map<string, string>()
  private readonly notifiedScans = new Set<string>()
  private initialized = false
  private stopped = true
  private timer: unknown = null
  private polling: Promise<void> | null = null

  constructor(private readonly dependencies: SecurityAlertBridgeDependencies) {
    this.intervalMs = Math.max(1_000, dependencies.intervalMs || DEFAULT_INTERVAL_MS)
    this.maxSeenIds = Math.max(200, dependencies.maxSeenIds || DEFAULT_MAX_SEEN_IDS)
    this.schedule = dependencies.setInterval || ((callback, intervalMs) => setInterval(callback, intervalMs))
    this.cancel = dependencies.clearInterval || ((timer) => clearInterval(timer as NodeJS.Timeout))
    this.now = dependencies.now || Date.now
    this.semanticCooldownMs = Math.max(1_000, dependencies.semanticCooldownMs || DEFAULT_SEMANTIC_COOLDOWN_MS)
  }

  start(): void {
    if (!this.stopped) return
    this.stopped = false
    void this.pollNow()
    this.timer = this.schedule(() => { void this.pollNow() }, this.intervalMs)
  }

  stop(): void {
    this.stopped = true
    if (this.timer !== null) {
      this.cancel(this.timer)
      this.timer = null
    }
  }

  pollNow(): Promise<void> {
    if (this.stopped) return Promise.resolve()
    if (this.polling) return this.polling
    const task = this.poll()
    const wrapped = task.finally(() => {
      if (this.polling === wrapped) this.polling = null
    })
    this.polling = wrapped
    return wrapped
  }

  private remember(id: string): boolean {
    if (this.seenIds.has(id)) return false
    this.seenIds.add(id)
    this.seenOrder.push(id)
    while (this.seenOrder.length > this.maxSeenIds) {
      const oldest = this.seenOrder.shift()
      if (oldest) this.seenIds.delete(oldest)
    }
    return true
  }

  private rememberSemanticAlert(event: AlertEvent): boolean {
    const now = this.now()
    const key = `${event.outcome}\0${event.application.toLocaleLowerCase()}\0${event.target.toLocaleLowerCase()}`
    const previous = this.semanticAlerts.get(key) || 0
    for (const [candidate, timestamp] of this.semanticAlerts) {
      if (now - timestamp > this.semanticCooldownMs) this.semanticAlerts.delete(candidate)
    }
    if (previous > 0 && now - previous < this.semanticCooldownMs) return false
    this.semanticAlerts.set(key, now)
    return true
  }

  private async poll(): Promise<void> {
    let rawEvents: unknown
    try {
      rawEvents = await this.dependencies.requestEvents()
    } catch {
      return
    }
    if (this.stopped || !Array.isArray(rawEvents)) return

    const events = rawEvents.map(readEvent).filter((event): event is AlertEvent => event !== null)
    const baseline = !this.initialized
    if (baseline) {
      for (const event of events) this.remember(event.id)
    } else {
      for (const event of events) {
        if (!this.remember(event.id) || !shouldAlert(event) || !this.rememberSemanticAlert(event)) continue
        const target = this.dependencies.getTarget()
        if (!target || this.stopped) continue
        try {
          target.send('security:alert', createUserSecurityAlert(event))
        } catch {
          // A closed renderer must not interrupt future broker polling.
        }
      }
    }
    await this.pollScans(baseline)
    this.initialized = true
  }

  private async pollScans(baseline: boolean): Promise<void> {
    if (!this.dependencies.requestScans || !this.dependencies.showNotice) return
    let rawScans: unknown
    try { rawScans = await this.dependencies.requestScans() } catch { return }
    if (!Array.isArray(rawScans) || this.stopped) return
    for (const scan of rawScans.map(readScan).filter((item): item is ScanNoticeState => item !== null)) {
      const previous = this.scanStates.get(scan.taskId)
      this.scanStates.set(scan.taskId, scan.state)
      if (baseline && scan.state === 'completed') this.notifiedScans.add(scan.taskId)
      if (baseline || scan.state !== 'completed' || previous === 'completed' || scan.findings === 0 ||
          this.notifiedScans.has(scan.taskId)) continue
      this.notifiedScans.add(scan.taskId)
      try {
        this.dependencies.showNotice({
          title: scan.quarantineFailedCount > 0 ? '病毒扫描完成，部分风险未隔离' : '病毒扫描完成',
          message: `发现 ${scan.findings} 个风险，已隔离 ${scan.quarantinedCount} 个，隔离失败 ${scan.quarantineFailedCount} 个。`,
          durationSeconds: 30,
        })
      } catch {}
    }
    while (this.scanStates.size > this.maxSeenIds) {
      const oldest = this.scanStates.keys().next().value
      if (typeof oldest !== 'string') break
      this.scanStates.delete(oldest)
      this.notifiedScans.delete(oldest)
    }
  }
}
