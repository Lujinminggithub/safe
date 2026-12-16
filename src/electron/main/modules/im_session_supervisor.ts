import { randomBytes } from 'node:crypto'

export interface ImSessionSupervisorOptions { executablePath: string; entryPath: string }
export interface ImSessionAuth { sessionId: number; userSid: string; token: Buffer }
export interface ImAgentProcess { sessionId: number; userSid: string; processId: number; processCreateTimeMs: number }
export interface ImSessionSupervisorDependencies {
  now(): number
  activeSession(): { success: boolean; sessionId?: number; userSid?: string }
  processAlive(identity: ImAgentProcess): boolean
  ready?(identity: ImAgentProcess): boolean
  writeBootstrap(value: { sessionId: number; userSid: string; token: string; entryPath: string }): string
  launch(input: { executablePath: string; arguments: string; checkExisting: false }): {
    success: boolean; processId: number; processCreateTimeMs: number
  }
  registerAuth(value: ImSessionAuth): void
  revokeAuth(sessionId: number): void
  terminate(identity: ImAgentProcess): void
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
  private current?: ImAgentProcess
  private restartCount = 0
  private nextLaunchAt = 0
  private paused = false
  private launchedAt = 0
  private lastStatus: ImSessionSupervisorStatus = { state: 'unsupported', sessionId: 0, processId: 0,
    restartCount: 0, errorCode: 'IM_AGENT_NOT_STARTED' }

  constructor(private readonly options: ImSessionSupervisorOptions,
    private readonly dependencies: ImSessionSupervisorDependencies) {}

  tick(): ImSessionSupervisorStatus {
    if (this.paused) return this.status('maintenance', null)
    const active = this.dependencies.activeSession()
    if (!active.success || !Number.isSafeInteger(active.sessionId) || Number(active.sessionId) < 1 ||
        typeof active.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(active.userSid)) {
      this.clearCurrent(true)
      return this.status('unsupported', 'IM_ACTIVE_SESSION_UNAVAILABLE')
    }
    if (this.current && (this.current.sessionId !== active.sessionId || this.current.userSid !== active.userSid)) {
      this.clearCurrent(true)
    }
    if (this.current && this.dependencies.processAlive(this.current)) {
      if (!this.dependencies.ready || this.dependencies.ready(this.current)) return this.status('active', null)
      if (this.dependencies.now() - this.launchedAt < 15000) return this.status('degraded', 'IM_AGENT_STARTING')
      this.clearCurrent(true)
      this.nextLaunchAt = this.dependencies.now() + BACKOFF_MS[Math.min(this.restartCount++, BACKOFF_MS.length - 1)]
      return this.status('degraded', 'IM_AGENT_HEALTH_TIMEOUT')
    }
    if (this.current) {
      this.dependencies.revokeAuth(this.current.sessionId)
      this.current = undefined
      this.nextLaunchAt = this.dependencies.now() + BACKOFF_MS[Math.min(this.restartCount, BACKOFF_MS.length - 1)]
      this.restartCount++
      return this.status('degraded', 'IM_AGENT_EXITED')
    }
    if (this.dependencies.now() < this.nextLaunchAt) return this.status('degraded', 'IM_AGENT_RESTART_BACKOFF')
    const token = randomBytes(32)
    try {
    const bootstrapPath = this.dependencies.writeBootstrap({ sessionId: Number(active.sessionId),
      userSid: active.userSid, token: token.toString('hex'), entryPath: this.options.entryPath })
    this.dependencies.registerAuth({ sessionId: Number(active.sessionId), userSid: active.userSid, token })
    const launched = this.dependencies.launch({ executablePath: this.options.executablePath,
      arguments: `--im-session-bootstrap-file="${bootstrapPath}" --im-agent-entry="${this.options.entryPath}"`,
      checkExisting: false })
    if (!launched.success || !Number.isSafeInteger(launched.processId) || launched.processId < 1 ||
        !Number.isSafeInteger(launched.processCreateTimeMs) || launched.processCreateTimeMs < 1) {
      this.dependencies.revokeAuth(Number(active.sessionId))
      this.nextLaunchAt = this.dependencies.now() + BACKOFF_MS[Math.min(this.restartCount++, BACKOFF_MS.length - 1)]
      return this.status('degraded', 'IM_AGENT_LAUNCH_FAILED')
    }
    this.current = { sessionId: Number(active.sessionId), userSid: active.userSid, processId: launched.processId,
      processCreateTimeMs: launched.processCreateTimeMs }
    this.launchedAt = this.dependencies.now()
    return this.status(this.dependencies.ready ? 'degraded' : 'active', this.dependencies.ready ? 'IM_AGENT_STARTING' : null)
    } catch {
      this.dependencies.revokeAuth(Number(active.sessionId))
      token.fill(0)
      this.nextLaunchAt = this.dependencies.now() + BACKOFF_MS[Math.min(this.restartCount++, BACKOFF_MS.length - 1)]
      return this.status('degraded', 'IM_AGENT_LAUNCH_FAILED')
    }
  }

  pause(): void { this.paused = true; this.clearCurrent(true) }
  resume(): void { this.paused = false; this.nextLaunchAt = 0 }
  stop(): void { this.pause() }
  snapshot(): ImSessionSupervisorStatus { return structuredClone(this.lastStatus) }

  private clearCurrent(terminate: boolean): void {
    if (!this.current) return
    if (terminate && this.dependencies.processAlive(this.current)) this.dependencies.terminate(this.current)
    this.dependencies.revokeAuth(this.current.sessionId)
    this.current = undefined
  }

  private status(state: ImSessionSupervisorStatus['state'], errorCode: string | null): ImSessionSupervisorStatus {
    this.lastStatus = { state, sessionId: this.current?.sessionId || 0, processId: this.current?.processId || 0,
      restartCount: this.restartCount, errorCode }
    return structuredClone(this.lastStatus)
  }
}

type Session = { sessionId: number; userSid: string }
type SessionWorker = Pick<ImSessionSupervisor, 'tick' | 'snapshot' | 'pause' | 'resume' | 'stop'>
export class ImSessionSupervisorFleet {
  private readonly workers = new Map<number, { userSid: string; worker: SessionWorker }>()
  private paused = false
  private failed = false
  private pauseExpiresAt = Number.POSITIVE_INFINITY
  constructor(private readonly listSessions: () => Session[], private readonly create: (session: Session) => SessionWorker,
    private readonly canResume: () => boolean = () => false, private readonly now: () => number = Date.now) {}
  tick(): ImSessionSupervisorStatus {
    if (this.paused) {
      if (this.now() >= this.pauseExpiresAt && this.canResume()) this.resume()
      else return this.snapshot()
    }
    try {
    this.failed = false
    const sessions = this.listSessions().slice(0, 32)
    for (const [id, entry] of this.workers) {
      if (!sessions.some(session => session.sessionId === id && session.userSid === entry.userSid)) {
        entry.worker.stop(); this.workers.delete(id)
      }
    }
    for (const session of sessions) {
      if (!this.workers.has(session.sessionId)) this.workers.set(session.sessionId,
        { userSid: session.userSid, worker: this.create(session) })
      this.workers.get(session.sessionId)!.worker.tick()
    }
    return this.snapshot()
    } catch { this.failed = true; return this.snapshot() }
  }
  snapshots(): ImSessionSupervisorStatus[] { return [...this.workers.values()].map(entry => entry.worker.snapshot()) }
  snapshot(): ImSessionSupervisorStatus {
    if (this.failed) return { state: 'degraded', sessionId: 0, processId: 0, restartCount: 0, errorCode: 'IM_SUPERVISOR_FAILED' }
    const statuses = this.snapshots()
    const primary = statuses.find(status => status.state !== 'active') || statuses[0]
    return this.paused ? { state: 'maintenance', sessionId: 0, processId: 0, restartCount: 0, errorCode: null }
      : primary || { state: 'unsupported', sessionId: 0, processId: 0, restartCount: 0, errorCode: 'IM_ACTIVE_SESSION_UNAVAILABLE' }
  }
  pause(ttlMs = 300000): void {
    this.paused = true
    this.pauseExpiresAt = this.now() + Math.max(1000, Math.min(300000, ttlMs))
    let error: unknown
    for (const entry of this.workers.values()) try { entry.worker.pause() } catch (failure) { error = failure }
    if (error) { this.failed = true; throw error }
  }
  resume(): void { for (const entry of this.workers.values()) entry.worker.resume(); this.paused = false }
  stop(): void { this.pause(); this.pauseExpiresAt = Number.POSITIVE_INFINITY; this.workers.clear() }
}
