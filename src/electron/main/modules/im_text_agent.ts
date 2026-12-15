import { Buffer } from 'node:buffer'
import { evaluateImText as defaultEvaluateImText } from './im_text_policy'
import {
  parseImApplicationDescriptor,
  parseImTextPolicy,
  type ImAdapterHealth,
  type ImApplicationDescriptor,
  type ImArchitecture,
  type ImTextPolicy,
  type ImTextVerdict,
} from './im_text_protocol'

export { evaluateImText } from './im_text_policy'

export interface ImTextTarget {
  adapterId: string
  processId: number
  processCreateTimeMs: number
  architecture: ImArchitecture
  imageName: string
  publisher: string
  uiThreadId: number
  topLevelWindow: string
  editorWindow: string
  sendWindow: string
  sendCommandId: number
  topLevelClass?: string
}

interface NativeEditor {
  processId: number
  processCreateTimeMs: number
  topLevelWindow: string
  editorWindow: string
  runtimeId: string
  isPassword: boolean
  pattern: string
}

export interface ImTextAgentOptions {
  sessionId: number
  userSid: string
  policyGeneration: number
  policy: ImTextPolicy
  descriptors: ImApplicationDescriptor[]
  hookDlls: Record<ImArchitecture, string>
  debounceMs: number
  maxTargets: number
}

export interface ImTextAgentDependencies {
  native: {
    cache: {
      create(input: { sessionId: number; userSid: string; capacity: number }): { mappingName: string; nonce: string }
      publish(verdict: ImTextVerdict): boolean
      remove(processId: number, processCreateTimeMs: number): boolean
      close(): void
    }
    uia: {
      discover(input: { processId: number; processCreateTimeMs: number; descriptor: Record<string, string> }):
        { state: string; editor?: NativeEditor; errorCode?: string }
      snapshot(editor: NativeEditor): { state: string; text?: string; runtimeId?: string; errorCode?: string }
      watch(editor: NativeEditor, callback: (event: { event: string }) => void): string | null
      unwatch(watchId: string): boolean
    }
    hook: {
      install(input: Record<string, unknown>): { success: boolean; win32Error: number; hookId?: string }
      setContext(hookId: string, input: {
        contentRevision: number; contentSha256: string; policyGeneration: number
      }): boolean
      remove(hookId: string): { success: boolean; win32Error: number }
    }
  }
  targets: {
    subscribe(handlers: {
      started(target: ImTextTarget): void | Promise<void>
      exited(target: Pick<ImTextTarget, 'processId' | 'processCreateTimeMs'>): void | Promise<void>
    }): () => void
  }
  evaluateImText: typeof defaultEvaluateImText
  monotonicMs(): number
  schedule(callback: () => void | Promise<void>, delayMs: number): () => void
  logger: {
    info(code: string, fields?: Record<string, string | number | boolean>): void
    error(code: string, fields?: Record<string, string | number | boolean>): void
  }
  nowIso(): string
}

interface ActiveTarget {
  target: ImTextTarget
  descriptor: ImApplicationDescriptor
  editor: NativeEditor
  hookId: string
  watchId: string
  revision: number
  cancelPending?: () => void
}

const activeSessions = new Set<number>()

function targetKey(target: Pick<ImTextTarget, 'processId' | 'processCreateTimeMs'>): string {
  return `${target.processId}:${target.processCreateTimeMs}`
}

function validPositive(value: number, maximum = Number.MAX_SAFE_INTEGER): boolean {
  return Number.isSafeInteger(value) && value > 0 && value <= maximum
}

function cleanError(value: unknown, fallback: string): string {
  const text = typeof value === 'string' && /^[A-Z0-9_:-]{1,128}$/u.test(value) ? value : fallback
  return text
}

function validTarget(target: ImTextTarget): boolean {
  return !!target && /^[A-Za-z0-9._:-]{1,128}$/u.test(target.adapterId) &&
    validPositive(target.processId, 0xffff_ffff) && validPositive(target.processCreateTimeMs) &&
    ['x86', 'x64'].includes(target.architecture) && typeof target.imageName === 'string' &&
    target.imageName.length >= 1 && target.imageName.length <= 128 && typeof target.publisher === 'string' &&
    target.publisher.length >= 1 && target.publisher.length <= 256 && validPositive(target.uiThreadId, 0xffff_ffff) &&
    /^0x[a-fA-F0-9]{1,16}$/u.test(target.topLevelWindow) && /^0x[a-fA-F0-9]{1,16}$/u.test(target.editorWindow) &&
    /^0x[a-fA-F0-9]{1,16}$/u.test(target.sendWindow) && validPositive(target.sendCommandId, 0xffff)
}

export class ImTextAgent {
  private readonly descriptors: ImApplicationDescriptor[]
  private policy: ImTextPolicy
  private policyGeneration: number
  private readonly active = new Map<string, ActiveTarget>()
  private readonly health = new Map<string, ImAdapterHealth>()
  private unsubscribe?: () => void
  private cache?: { mappingName: string; nonce: string }
  private started = false

  constructor(private readonly options: ImTextAgentOptions, private readonly dependencies: ImTextAgentDependencies) {
    if (!validPositive(options.sessionId, 0xffff_ffff) || !/^S-[0-9-]{3,184}$/u.test(options.userSid) ||
        !validPositive(options.policyGeneration, 0xffff_ffff) || !validPositive(options.debounceMs, 5_000) ||
        !validPositive(options.maxTargets, 64) || !options.hookDlls.x86 || !options.hookDlls.x64) {
      throw new Error('IM_AGENT_OPTIONS_INVALID')
    }
    this.policy = parseImTextPolicy(options.policy)
    this.policyGeneration = options.policyGeneration
    this.descriptors = options.descriptors.map(parseImApplicationDescriptor)
    if (!this.descriptors.length || new Set(this.descriptors.map(item => item.adapterId)).size !== this.descriptors.length) {
      throw new Error('IM_AGENT_DESCRIPTORS_INVALID')
    }
  }

  async start(): Promise<void> {
    if (this.started) return
    if (activeSessions.has(this.options.sessionId)) throw new Error('IM_AGENT_SESSION_ALREADY_ACTIVE')
    activeSessions.add(this.options.sessionId)
    let cacheCreated = false
    try {
      this.cache = this.dependencies.native.cache.create({
        sessionId: this.options.sessionId,
        userSid: this.options.userSid,
        capacity: Math.max(16, this.options.maxTargets * 4),
      })
      cacheCreated = true
      this.started = true
      this.unsubscribe = this.dependencies.targets.subscribe({
        started: target => this.onTargetStartedSafe(target),
        exited: target => this.onTargetExitedSafe(target),
      })
      this.dependencies.logger.info('IM_AGENT_STARTED', { sessionId: this.options.sessionId })
    } catch {
      if (cacheCreated) try { this.dependencies.native.cache.close() } catch { /* best-effort startup rollback */ }
      activeSessions.delete(this.options.sessionId)
      this.cache = undefined
      this.started = false
      throw new Error('IM_AGENT_START_FAILED')
    }
  }

  async stop(): Promise<void> {
    if (!this.started) return
    this.unsubscribe?.()
    this.unsubscribe = undefined
    for (const state of [...this.active.values()]) {
      try { this.removeTarget(state) } catch { /* continue bounded cleanup */ }
    }
    this.active.clear()
    this.dependencies.native.cache.close()
    this.cache = undefined
    this.started = false
    activeSessions.delete(this.options.sessionId)
    this.dependencies.logger.info('IM_AGENT_STOPPED', { sessionId: this.options.sessionId })
  }

  updatePolicy(input: { policy: ImTextPolicy; policyGeneration: number }): void {
    if (!validPositive(input.policyGeneration, 0xffff_ffff) || input.policyGeneration <= this.policyGeneration) {
      throw new Error('IM_AGENT_POLICY_GENERATION_INVALID')
    }
    this.policy = parseImTextPolicy(input.policy)
    this.policyGeneration = input.policyGeneration
    for (const state of this.active.values()) {
      state.cancelPending?.()
      this.dependencies.native.hook.setContext(state.hookId, {
        contentRevision: state.revision,
        contentSha256: '0'.repeat(64),
        policyGeneration: this.policyGeneration,
      })
      state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state), 0)
    }
    this.dependencies.logger.info('IM_AGENT_POLICY_UPDATED', { policyGeneration: this.policyGeneration })
  }

  status(): ImAdapterHealth[] {
    return [...this.health.values()].map(item => structuredClone(item))
  }

  private descriptorFor(target: ImTextTarget): ImApplicationDescriptor | undefined {
    const descriptor = this.descriptors.find(item => item.adapterId === target.adapterId)
    if (!descriptor || !descriptor.process.names.some(name => name.toLocaleLowerCase() === target.imageName.toLocaleLowerCase()) ||
        !descriptor.process.publishers.includes(target.publisher) || !descriptor.process.architectures.includes(target.architecture) ||
        (target.topLevelClass && descriptor.windows.topLevelClasses.length > 0 &&
          !descriptor.windows.topLevelClasses.includes(target.topLevelClass))) return undefined
    return descriptor
  }

  private recordHealth(target: ImTextTarget, state: ImAdapterHealth['state'], errorCode: string | null): void {
    this.health.set(targetKey(target), {
      schemaVersion: 1,
      adapterId: target.adapterId.slice(0, 128),
      state,
      architecture: target.architecture,
      processId: target.processId,
      processCreateTimeMs: target.processCreateTimeMs,
      policyGeneration: this.policyGeneration,
      lastProbeAt: this.dependencies.nowIso(),
      lastErrorCode: errorCode,
    })
  }

  private async onTargetStarted(target: ImTextTarget): Promise<void> {
    if (!this.started || this.active.has(targetKey(target))) return
    if (this.active.size >= this.options.maxTargets) {
      this.recordHealth(target, 'degraded', 'IM_TARGET_LIMIT')
      this.dependencies.logger.error('IM_TARGET_LIMIT', { processId: target.processId })
      return
    }
    const descriptor = this.descriptorFor(target)
    if (!descriptor) {
      this.recordHealth(target, 'unsupported', 'IM_DESCRIPTOR_MISMATCH')
      return
    }
    const probe = this.dependencies.native.uia.discover({
      processId: target.processId,
      processCreateTimeMs: target.processCreateTimeMs,
      descriptor: {
        topLevelWindow: target.topLevelWindow,
        editorWindow: target.editorWindow,
        sendWindow: target.sendWindow,
      },
    })
    if (probe.state !== 'active' || !probe.editor || probe.editor.isPassword) {
      this.recordHealth(target, 'unsupported', cleanError(probe.errorCode, 'IM_EDITOR_UNSUPPORTED'))
      return
    }
    const installed = this.dependencies.native.hook.install({
      hookDllPath: this.options.hookDlls[target.architecture],
      mappingName: this.cache?.mappingName,
      nonce: this.cache?.nonce,
      sessionId: this.options.sessionId,
      processId: target.processId,
      processCreateTimeMs: target.processCreateTimeMs,
      uiThreadId: target.uiThreadId,
      topLevelWindow: target.topLevelWindow,
      editorWindow: target.editorWindow,
      sendWindow: target.sendWindow,
      editorRuntimeId: probe.editor.runtimeId,
      policyGeneration: this.policyGeneration,
      sendCommandId: target.sendCommandId,
    })
    if (!installed.success || !installed.hookId) {
      this.recordHealth(target, 'degraded', `IM_HOOK_INSTALL_${installed.win32Error || 0}`)
      return
    }
    const state: ActiveTarget = {
      target: structuredClone(target), descriptor, editor: probe.editor,
      hookId: installed.hookId, watchId: '', revision: 0,
    }
    let watchId: string | null
    try {
      watchId = this.dependencies.native.uia.watch(probe.editor, () => this.onEditorChanged(state))
    } catch {
      this.dependencies.native.hook.remove(state.hookId)
      throw new Error('IM_EDITOR_WATCH_FAILED')
    }
    if (!watchId) {
      this.dependencies.native.hook.remove(state.hookId)
      this.recordHealth(target, 'degraded', 'IM_EDITOR_WATCH_FAILED')
      return
    }
    state.watchId = watchId
    this.active.set(targetKey(target), state)
    this.recordHealth(target, this.policy.enabled ? 'active' : 'disabled', null)
  }

  private async onTargetStartedSafe(target: ImTextTarget): Promise<void> {
    if (!validTarget(target)) {
      this.dependencies.logger.error('IM_TARGET_INVALID')
      return
    }
    try {
      await this.onTargetStarted(target)
    } catch {
      this.recordHealth(target, 'degraded', 'IM_TARGET_START_FAILED')
      this.dependencies.logger.error('IM_TARGET_START_FAILED', { processId: target.processId })
    }
  }

  private onEditorChanged(state: ActiveTarget): void {
    if (!this.active.has(targetKey(state.target))) return
    state.revision += 1
    state.cancelPending?.()
    state.cancelPending = this.dependencies.schedule(() => this.evaluateTarget(state), this.options.debounceMs)
  }

  private async evaluateTarget(state: ActiveTarget): Promise<void> {
    state.cancelPending = undefined
    if (!this.active.has(targetKey(state.target))) return
    const snapshot = this.dependencies.native.uia.snapshot(state.editor)
    if (snapshot.state !== 'active' || typeof snapshot.text !== 'string' || snapshot.runtimeId !== state.editor.runtimeId) {
      this.recordHealth(state.target, 'degraded', cleanError(snapshot.errorCode, 'IM_SNAPSHOT_UNAVAILABLE'))
      return
    }
    const temporary = Buffer.from(snapshot.text, 'utf8')
    try {
      const evaluated = this.dependencies.evaluateImText({
        text: temporary.toString('utf8'),
        policyGeneration: this.policyGeneration,
        policy: this.policy,
        identity: {
          sessionId: this.options.sessionId,
          processId: state.target.processId,
          processCreateTimeMs: state.target.processCreateTimeMs,
          topLevelWindow: state.target.topLevelWindow,
          editorRuntimeId: state.editor.runtimeId,
          contentRevision: state.revision,
        },
        nowMonotonicMs: this.dependencies.monotonicMs(),
      })
      const { truncated: _truncated, ...verdict } = evaluated
      if (!this.dependencies.native.cache.publish(verdict) ||
          !this.dependencies.native.hook.setContext(state.hookId, {
            contentRevision: verdict.contentRevision,
            contentSha256: verdict.contentSha256,
            policyGeneration: verdict.policyGeneration,
          })) {
        this.recordHealth(state.target, 'degraded', 'IM_VERDICT_PUBLISH_FAILED')
        return
      }
      this.recordHealth(state.target, this.policy.enabled ? 'active' : 'disabled', null)
      this.dependencies.logger.info('IM_VERDICT_PUBLISHED', {
        processId: state.target.processId,
        policyGeneration: verdict.policyGeneration,
        action: verdict.action,
        ruleCount: verdict.ruleIds.length,
        contentRevision: verdict.contentRevision,
      })
    } catch {
      this.recordHealth(state.target, 'degraded', 'IM_EVALUATION_FAILED')
      this.dependencies.logger.error('IM_EVALUATION_FAILED', { processId: state.target.processId })
    } finally {
      temporary.fill(0)
    }
  }

  private async onTargetExited(target: Pick<ImTextTarget, 'processId' | 'processCreateTimeMs'>): Promise<void> {
    const state = this.active.get(targetKey(target))
    if (!state) return
    this.removeTarget(state)
    this.active.delete(targetKey(target))
    this.health.delete(targetKey(target))
  }

  private async onTargetExitedSafe(target: Pick<ImTextTarget, 'processId' | 'processCreateTimeMs'>): Promise<void> {
    if (!target || !validPositive(target.processId, 0xffff_ffff) || !validPositive(target.processCreateTimeMs)) return
    try { await this.onTargetExited(target) } catch {
      this.dependencies.logger.error('IM_TARGET_EXIT_CLEANUP_FAILED', { processId: target.processId })
    }
  }

  private removeTarget(state: ActiveTarget): void {
    try { state.cancelPending?.() } catch { /* continue cleanup */ }
    if (state.watchId) try { this.dependencies.native.uia.unwatch(state.watchId) } catch { /* continue cleanup */ }
    try { this.dependencies.native.hook.remove(state.hookId) } catch { /* continue cleanup */ }
    try { this.dependencies.native.cache.remove(state.target.processId, state.target.processCreateTimeMs) } catch { /* continue cleanup */ }
  }
}
