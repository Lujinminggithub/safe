import { randomBytes } from 'node:crypto'

export interface ImSessionSupervisorOptions { executablePath: string; entryPath: string }
export interface ImSessionAuth { sessionId: number; userSid: string; token: Buffer }
export interface ImSessionSupervisorDependencies {
  now(): number
  activeSession(): { success: boolean; sessionId?: number; userSid?: string }
  processAlive(processId: number): boolean
  writeBootstrap(value: { sessionId: number; userSid: string; token: string; entryPath: string }): string
  launch(input: { executablePath: string; arguments: string; checkExisting: false }): { success: boolean; processId: number }
  registerAuth(value: ImSessionAuth): void
  revokeAuth(sessionId: number): void
  terminate(processId: number): void
}

export interface ImSessionSupervisorStatus {
  state: 'active' | 'degraded' | 'unsupported' | 'maintenance'
  sessionId: number
  processId: number
  restartCount: number
  errorCode: string | null
}

const BACKOFF_MS = [1000, 2000, 5000, 10000, 30000]

export class ImSessionSupervisor {
  private current?: { sessionId: number; userSid: string; processId: number }
  private restartCount = 0
  private nextLaunchAt = 0
  private paused = false
  private lastStatus: ImSessionSupervisorStatus = { state: 'unsupported', sessionId: 0, processId: 0,
    restartCount: 0, errorCode: 'IM_AGENT_NOT_STARTED' }

  constructor(private readonly options: ImSessionSupervisorOptions,
    private readonly dependencies: ImSessionSupervisorDependencies) {}

  tick(): ImSessionSupervisorStatus {
    if (this.paused) return this.status('maintenance', null)
    const active = this.dependencies.activeSession()
    if (!active.success || !Number.isSafeInteger(active.sessionId) || Number(active.sessionId) < 1 ||
        typeof active.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(active.userSid)) {
      this.clearCurrent(false)
      return this.status('unsupported', 'IM_ACTIVE_SESSION_UNAVAILABLE')
    }
    if (this.current && (this.current.sessionId !== active.sessionId || this.current.userSid !== active.userSid)) {
      this.clearCurrent(true)
    }
    if (this.current && this.dependencies.processAlive(this.current.processId)) return this.status('active', null)
    if (this.current) {
      this.dependencies.revokeAuth(this.current.sessionId)
      this.current = undefined
      this.nextLaunchAt = this.dependencies.now() + BACKOFF_MS[Math.min(this.restartCount, BACKOFF_MS.length - 1)]
      this.restartCount++
      return this.status('degraded', 'IM_AGENT_EXITED')
    }
    if (this.dependencies.now() < this.nextLaunchAt) return this.status('degraded', 'IM_AGENT_RESTART_BACKOFF')
    const token = randomBytes(32)
    const bootstrapPath = this.dependencies.writeBootstrap({ sessionId: Number(active.sessionId),
      userSid: active.userSid, token: token.toString('hex'), entryPath: this.options.entryPath })
    this.dependencies.registerAuth({ sessionId: Number(active.sessionId), userSid: active.userSid, token })
    const launched = this.dependencies.launch({ executablePath: this.options.executablePath,
      arguments: `--im-session-bootstrap-file="${bootstrapPath}" --im-agent-entry="${this.options.entryPath}"`,
      checkExisting: false })
    if (!launched.success || !Number.isSafeInteger(launched.processId) || launched.processId < 1) {
      this.dependencies.revokeAuth(Number(active.sessionId))
      this.nextLaunchAt = this.dependencies.now() + BACKOFF_MS[Math.min(this.restartCount++, BACKOFF_MS.length - 1)]
      return this.status('degraded', 'IM_AGENT_LAUNCH_FAILED')
    }
    this.current = { sessionId: Number(active.sessionId), userSid: active.userSid, processId: launched.processId }
    return this.status('active', null)
  }

  pause(): void { this.paused = true; this.clearCurrent(true) }
  resume(): void { this.paused = false; this.nextLaunchAt = 0 }
  stop(): void { this.pause() }
  snapshot(): ImSessionSupervisorStatus { return structuredClone(this.lastStatus) }

  private clearCurrent(terminate: boolean): void {
    if (!this.current) return
    if (terminate) this.dependencies.terminate(this.current.processId)
    this.dependencies.revokeAuth(this.current.sessionId)
    this.current = undefined
  }

  private status(state: ImSessionSupervisorStatus['state'], errorCode: string | null): ImSessionSupervisorStatus {
    this.lastStatus = { state, sessionId: this.current?.sessionId || 0, processId: this.current?.processId || 0,
      restartCount: this.restartCount, errorCode }
    return structuredClone(this.lastStatus)
  }
}
