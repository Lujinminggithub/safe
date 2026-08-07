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
  getTarget: () => SecurityAlertTarget | null
  setInterval?: (callback: () => void, intervalMs: number) => unknown
  clearInterval?: (timer: unknown) => void
  intervalMs?: number
  maxSeenIds?: number
}

interface AlertEvent {
  id: string
  severity: UserSecurityAlert['severity']
  application: string
  target: string
  outcome: 'observed' | 'blocked' | 'contained' | 'failed'
}

const DEFAULT_INTERVAL_MS = 5_000
const DEFAULT_MAX_SEEN_IDS = 1_024
const INTERNAL_CONTENT = /rule\s*id|evidence|att\s*&\s*ck|\bt\d{4}(?:\.\d{3})?\b|policy\s*generation|capabilit(?:y|ies)|\bedr-[a-z0-9-]+/iu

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
  if (value === null || value.length > maxLength * 4) return fallback
  const cleaned = value.normalize('NFKC')
    .replace(/[\u0000-\u001f\u007f-\u009f]+/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
  if (INTERNAL_CONTENT.test(cleaned) || /^[\[{]/u.test(cleaned)) return fallback
  return cleaned ? cleaned.slice(0, maxLength) : fallback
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
  return event.outcome !== 'observed' || event.severity === 'high' || event.severity === 'critical'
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
  private initialized = false
  private stopped = true
  private timer: unknown = null
  private polling: Promise<void> | null = null

  constructor(private readonly dependencies: SecurityAlertBridgeDependencies) {
    this.intervalMs = Math.max(1_000, dependencies.intervalMs || DEFAULT_INTERVAL_MS)
    this.maxSeenIds = Math.max(200, dependencies.maxSeenIds || DEFAULT_MAX_SEEN_IDS)
    this.schedule = dependencies.setInterval || ((callback, intervalMs) => setInterval(callback, intervalMs))
    this.cancel = dependencies.clearInterval || ((timer) => clearInterval(timer as NodeJS.Timeout))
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

  private async poll(): Promise<void> {
    let rawEvents: unknown
    try {
      rawEvents = await this.dependencies.requestEvents()
    } catch {
      return
    }
    if (this.stopped || !Array.isArray(rawEvents)) return

    const events = rawEvents.map(readEvent).filter((event): event is AlertEvent => event !== null)
    if (!this.initialized) {
      for (const event of events) this.remember(event.id)
      this.initialized = true
      return
    }

    for (const event of events) {
      if (!this.remember(event.id) || !shouldAlert(event)) continue
      const target = this.dependencies.getTarget()
      if (!target || this.stopped) continue
      try {
        target.send('security:alert', createUserSecurityAlert(event))
      } catch {
        // A closed renderer must not interrupt future broker polling.
      }
    }
  }
}
