import { Buffer } from 'node:buffer'
import { evaluateImText } from '../domain/policy'
import { parseImApplicationProfile, parseImTextPolicy } from '../domain/protocol'
import type {
  ImAdapterHealth,
  ImApplicationProfile,
  ImTextPolicy,
} from '../domain/types'
import type {
  ImEditor,
  ImPlatformAdapter,
  ImPlatformErrorCode,
  ImTarget,
  InterceptionHandle,
  WatchHandle,
} from './ports'

export interface ImTextAgentOptions {
  sessionId: number
  sessionPrincipal: string
  policyGeneration: number
  policy: ImTextPolicy
  profiles: ImApplicationProfile[]
  debounceMs: number
  maxTargets: number
}

export interface ImTextAgentDependencies {
  adapter: ImPlatformAdapter
  monotonicMs(): number
  schedule(callback: () => void | Promise<void>, delayMs: number): () => void
  logger: {
    info(code: string, fields?: Record<string, string | number | boolean>): void
    error(code: string, fields?: Record<string, string | number | boolean>): void
  }
  nowIso(): string
  audit?(event: { adapterId: string; processId: number; processInstanceId: string
    action: 'allow' | 'audit' | 'block'; contentSha256: string; ruleIds: string[]
    policyGeneration: number; occurredAt: string }): void | Promise<void>
}

interface ActiveTarget {
  target: ImTarget
  editor: ImEditor
  profile: ImApplicationProfile
  interception: InterceptionHandle
  watch: WatchHandle
  revision: number
  cancelPending?: () => void
}

const activeSessions = new Set<string>()

function sessionKey(platform: string, sessionId: number, principal: string): string {
  return `${platform}:${sessionId}:${principal}`
}

function validPositive(value: number, maximum = Number.MAX_SAFE_INTEGER): boolean {
  return Number.isSafeInteger(value) && value > 0 && value <= maximum
}

function validIdentity(target: ImTarget): boolean {
  const identity = target?.identity
  return !!identity && identity.platform === target.identity.platform &&
    validPositive(identity.processId, 0xffff_ffff) && /^[A-Za-z0-9:._-]{1,128}$/u.test(identity.processInstanceId) &&
    /^[A-Za-z0-9:._-]{1,256}$/u.test(identity.targetId) && /^[A-Za-z0-9:._-]{1,256}$/u.test(identity.surfaceId) &&
    /^[A-Za-z0-9:._-]{1,256}$/u.test(identity.editorId) && target.adapterId.length > 0 && target.adapterId.length <= 128
}

export class ImTextAgent {
  private profiles: ImApplicationProfile[]
  private readonly active = new Map<string, ActiveTarget>()
  private readonly health = new Map<string, ImAdapterHealth>()
  private policy: ImTextPolicy
  private policyGeneration: number
  private unsubscribe?: () => void
  private started = false
  private sessionLock = ''

  constructor(private readonly options: ImTextAgentOptions, private readonly dependencies: ImTextAgentDependencies) {
    if (!validPositive(options.sessionId, 0xffff_ffff) ||
        !/^[A-Za-z0-9:._-]{1,256}$/u.test(options.sessionPrincipal) ||
        !validPositive(options.policyGeneration, 0xffff_ffff) || !validPositive(options.debounceMs, 5000) ||
        !validPositive(options.maxTargets, 64)) throw new Error('IM_AGENT_OPTIONS_INVALID')
    this.policy = parseImTextPolicy(options.policy)
    this.policyGeneration = options.policyGeneration
    this.profiles = options.profiles.map(parseImApplicationProfile)
    if (new Set(this.profiles.map(item => item.adapterId)).size !== this.profiles.length) {
      throw new Error('IM_AGENT_PROFILES_INVALID')
    }
  }

  async start(): Promise<void> {
    if (this.started) return
    this.sessionLock = sessionKey(this.dependencies.adapter.platform, this.options.sessionId, this.options.sessionPrincipal)
    if (activeSessions.has(this.sessionLock)) throw new Error('IM_AGENT_SESSION_ALREADY_ACTIVE')
    activeSessions.add(this.sessionLock)
    let storeOpened = false
    try {
      const opened = this.dependencies.adapter.verdicts.open({
        sessionId: this.options.sessionId, sessionPrincipal: this.options.sessionPrincipal,
      }, Math.max(16, this.options.maxTargets * 4))
      if (!opened.success) throw new Error(opened.errorCode || 'IM_VERDICT_STORE_UNAVAILABLE')
      storeOpened = true
      this.started = true
      this.unsubscribe = this.dependencies.adapter.discovery.subscribe({
        started: target => this.startTargetSafe(target), exited: identity => this.exitTargetSafe(identity),
      })
      this.dependencies.logger.info('IM_AGENT_STARTED', { sessionId: this.options.sessionId })
    } catch (error) {
      if (storeOpened) try { this.dependencies.adapter.verdicts.close() } catch { /* rollback continues */ }
      this.started = false
      activeSessions.delete(this.sessionLock)
      throw error
    }
  }

  async stop(): Promise<void> {
    if (!this.started) return
    try { this.unsubscribe?.() } catch { /* cleanup continues */ }
    this.unsubscribe = undefined
    for (const state of [...this.active.values()]) this.removeTarget(state)
    this.active.clear()
    try { this.dependencies.adapter.verdicts.close() } catch { /* all other resources are already released */ }
    this.started = false
    activeSessions.delete(this.sessionLock)
    this.dependencies.logger.info('IM_AGENT_STOPPED', { sessionId: this.options.sessionId })
  }

  updatePolicy(input: { policy: ImTextPolicy; policyGeneration: number; profiles?: ImApplicationProfile[] }): void {
    if (!validPositive(input.policyGeneration, 0xffff_ffff) || input.policyGeneration <= this.policyGeneration) {
      throw new Error('IM_AGENT_POLICY_GENERATION_INVALID')
    }
    const policy = parseImTextPolicy(input.policy)
    const profiles = input.profiles?.map(parseImApplicationProfile) || this.profiles
    if (new Set(profiles.map(item => item.adapterId)).size !== profiles.length) throw new Error('IM_AGENT_PROFILES_INVALID')
    this.policy = policy
    this.profiles = profiles
    this.policyGeneration = input.policyGeneration
    for (const state of this.active.values()) {
      const nextProfile = this.profileFor(state.target)
      if (!this.policy.enabled || !nextProfile) {
        this.removeTarget(state)
        this.active.delete(state.target.identity.targetId)
        this.recordHealth(state.target, 'disabled', null)
        continue
      }
      state.profile = nextProfile
      state.cancelPending?.()
      this.dependencies.adapter.interception.update(state.interception, {
        policyGeneration: this.policyGeneration, contentRevision: state.revision,
        contentSha256: '0'.repeat(64), failureMode: this.policy.failureMode, sendGesture: state.profile.sendGesture || 'enter',
      })
      state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state), 0)
    }
  }

  status(): ImAdapterHealth[] {
    return [...this.health.values()].map(item => structuredClone(item))
  }

  private profileFor(target: ImTarget): ImApplicationProfile | undefined {
    return this.profiles.find(profile => profile.adapterId === target.adapterId &&
      profile.platforms.includes(target.identity.platform) && profile.process.architectures.includes(target.architecture) &&
      profile.process.names.some(name => name.toLocaleLowerCase() === target.imageName.toLocaleLowerCase()) &&
      profile.process.publishers.includes(target.publisher))
  }

  private recordHealth(target: ImTarget, state: ImAdapterHealth['state'], errorCode: string | null): void {
    if (!this.health.has(target.identity.targetId) && this.health.size >= 64) {
      const removable = [...this.health.keys()].find(key => !this.active.has(key))
      if (removable) this.health.delete(removable)
      else return
    }
    this.health.set(target.identity.targetId, {
      schemaVersion: 1, adapterId: target.adapterId, platform: target.identity.platform, state,
      architecture: target.architecture, processId: target.identity.processId,
      processInstanceId: target.identity.processInstanceId, policyGeneration: this.policyGeneration,
      lastProbeAt: this.dependencies.nowIso(), lastErrorCode: errorCode,
    })
  }

  private async startTargetSafe(target: ImTarget): Promise<void> {
    if (!validIdentity(target) || target.identity.platform !== this.dependencies.adapter.platform) {
      this.dependencies.logger.error('IM_TARGET_INVALID'); return
    }
    try { await this.startTarget(target) } catch {
      this.recordHealth(target, 'degraded', 'IM_TARGET_START_FAILED')
      this.dependencies.logger.error('IM_TARGET_START_FAILED', { processId: target.identity.processId })
    }
  }

  private async startTarget(target: ImTarget): Promise<void> {
    if (!this.started || this.active.has(target.identity.targetId)) return
    if (!this.policy.enabled) { this.recordHealth(target, 'disabled', null); return }
    if (this.active.size >= this.options.maxTargets) { this.recordHealth(target, 'degraded', 'IM_TARGET_LIMIT'); return }
    const profile = this.profileFor(target)
    if (!profile) { this.recordHealth(target, 'unsupported', 'IM_DESCRIPTOR_MISMATCH'); return }
    const probe = this.dependencies.adapter.editors.probe(target, profile)
    if (probe.state !== 'active' || !probe.editor || probe.editor.passwordProtected || !probe.editor.readableText) {
      const code: ImPlatformErrorCode = probe.editor?.passwordProtected
        ? 'IM_EDITOR_PASSWORD_PROTECTED' : probe.errorCode || 'IM_EDITOR_UNSUPPORTED'
      this.recordHealth(target, 'unsupported', code)
      return
    }
    const installed = this.dependencies.adapter.interception.install(target, probe.editor, {
      policyGeneration: this.policyGeneration,
      failureMode: this.policy.failureMode,
      sendGesture: profile.sendGesture || 'enter',
    })
    if (!installed.success || !installed.handle) {
      this.recordHealth(target, 'degraded', installed.errorCode || 'IM_INTERCEPTION_INSTALL_FAILED')
      return
    }
    const state: ActiveTarget = { target: structuredClone(target), editor: probe.editor, profile,
      interception: installed.handle, watch: '', revision: 0 }
    const watch = this.dependencies.adapter.editors.watch(probe.editor, () => this.editorChanged(state))
    if (!watch) {
      this.dependencies.adapter.interception.remove(state.interception)
      this.recordHealth(target, 'degraded', 'IM_EDITOR_SNAPSHOT_UNAVAILABLE')
      return
    }
    state.watch = watch
    this.active.set(target.identity.targetId, state)
    state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state), this.options.debounceMs)
    this.recordHealth(target, this.policy.enabled ? 'active' : 'disabled', null)
  }

  private editorChanged(state: ActiveTarget): void {
    if (!this.active.has(state.target.identity.targetId)) return
    state.revision++
    state.cancelPending?.()
    this.dependencies.adapter.interception.update(state.interception, {
      policyGeneration: this.policyGeneration, contentRevision: state.revision, contentSha256: '0'.repeat(64),
      failureMode: this.policy.failureMode, sendGesture: state.profile.sendGesture || 'enter',
    })
    state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state), this.options.debounceMs)
  }

  private async evaluateTarget(state: ActiveTarget): Promise<void> {
    state.cancelPending = undefined
    if (!this.active.has(state.target.identity.targetId)) return
    let snapshot
    try { snapshot = this.dependencies.adapter.editors.snapshot(state.editor) } catch {
      snapshot = { state: 'degraded', errorCode: 'IM_EDITOR_SNAPSHOT_UNAVAILABLE' as const }
    }
    if (snapshot.state !== 'active' || typeof snapshot.text !== 'string' || snapshot.editorId !== state.editor.editorId) {
      this.recordHealth(state.target, 'degraded', snapshot.errorCode || 'IM_EDITOR_SNAPSHOT_UNAVAILABLE')
      state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state), Math.max(100, this.options.debounceMs))
      return
    }
    const temporary = Buffer.from(snapshot.text, 'utf8')
    try {
      const evaluated = evaluateImText({ text: temporary.toString('utf8'), policyGeneration: this.policyGeneration,
        policy: this.policy, identity: { ...state.target.identity, contentRevision: state.revision },
        nowMonotonicMs: this.dependencies.monotonicMs() })
      const { truncated: _truncated, ...verdict } = evaluated
      if (!this.dependencies.adapter.verdicts.publish(verdict) ||
          !this.dependencies.adapter.interception.update(state.interception, {
            policyGeneration: verdict.policyGeneration, contentRevision: verdict.contentRevision,
            contentSha256: verdict.contentSha256,
            versionToken: snapshot.versionToken,
            failureMode: this.policy.failureMode, sendGesture: state.profile.sendGesture || 'enter',
          })) {
        this.recordHealth(state.target, 'degraded', 'IM_VERDICT_STORE_UNAVAILABLE')
        return
      }
      this.recordHealth(state.target, this.policy.enabled ? 'active' : 'disabled', null)
      this.dependencies.logger.info('IM_VERDICT_PUBLISHED', { processId: state.target.identity.processId,
        policyGeneration: verdict.policyGeneration, action: verdict.action, ruleCount: verdict.ruleIds.length,
        contentRevision: verdict.contentRevision })
      try {
        await this.dependencies.audit?.({ adapterId: state.target.adapterId,
          processId: verdict.processId, processInstanceId: verdict.processInstanceId, action: verdict.action,
          contentSha256: verdict.contentSha256, ruleIds: [...verdict.ruleIds],
          policyGeneration: verdict.policyGeneration, occurredAt: this.dependencies.nowIso() })
      } catch { this.dependencies.logger.error('IM_AUDIT_DELIVERY_FAILED', { processId: verdict.processId }) }
    } catch {
      this.recordHealth(state.target, 'degraded', 'IM_EVALUATION_FAILED')
      this.dependencies.logger.error('IM_EVALUATION_FAILED', { processId: state.target.identity.processId })
    } finally {
      temporary.fill(0)
      if (this.active.has(state.target.identity.targetId) && !state.cancelPending) {
        state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state),
          Math.max(50, Math.floor(this.policy.verdictTtlMs / 2)))
      }
    }
  }

  private async exitTargetSafe(identity: ImTarget['identity']): Promise<void> {
    try {
      const health = this.health.get(identity.targetId)
      if (health?.processInstanceId === identity.processInstanceId) this.health.delete(identity.targetId)
      const state = this.active.get(identity.targetId)
      if (!state || state.target.identity.processInstanceId !== identity.processInstanceId) return
      this.removeTarget(state)
      this.active.delete(identity.targetId)
      this.health.delete(identity.targetId)
    } catch { this.dependencies.logger.error('IM_TARGET_EXIT_CLEANUP_FAILED', { processId: identity.processId }) }
  }

  private removeTarget(state: ActiveTarget): void {
    try { state.cancelPending?.() } catch { /* cleanup continues */ }
    if (state.watch) try { this.dependencies.adapter.editors.unwatch(state.watch) } catch { /* cleanup continues */ }
    try { this.dependencies.adapter.interception.remove(state.interception) } catch { /* cleanup continues */ }
    try { this.dependencies.adapter.verdicts.remove(state.target.identity) } catch { /* cleanup continues */ }
  }
}
