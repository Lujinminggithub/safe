import type {
  EditorProbeResult,
  ImEditor,
  ImPlatformAdapter,
  ImPlatformErrorCode,
  ImTarget,
  InterceptionHandle,
  WatchHandle,
} from '../../application/ports'
import type { ImApplicationProfile, ImTargetIdentity, ImTextVerdict } from '../../domain/types'
import type { WindowsImTextNativeApi } from './native_contract'
import type { WindowsNativeEditor, WindowsNativeTarget, WindowsTargetDiscoverySource } from './types'

export interface WindowsImTextAdapterOptions {
  native: WindowsImTextNativeApi
  discovery: WindowsTargetDiscoverySource
  hookDlls: { x86: string; x64: string }
}

interface OpenStore {
  sessionId: number
  userSid: string
  mappingName: string
  nonce: string
}

function targetId(target: WindowsNativeTarget): string {
  return `windows:${target.processId}:${target.processCreateTimeMs}`
}

function validNativeTarget(target: WindowsNativeTarget): boolean {
  return !!target && (target.architecture === 'x86' || target.architecture === 'x64') &&
    Number.isSafeInteger(target.processId) && target.processId > 0 &&
    Number.isSafeInteger(target.processCreateTimeMs) && target.processCreateTimeMs > 0 &&
    Number.isSafeInteger(target.uiThreadId) && target.uiThreadId > 0 &&
    Number.isSafeInteger(target.sendCommandId) && target.sendCommandId >= (target.accessible ? 0 : 1) && target.sendCommandId <= 0xffff &&
    /^0x[a-fA-F0-9]{1,16}$/u.test(target.topLevelWindow) &&
    /^0x[a-fA-F0-9]{1,16}$/u.test(target.editorWindow) && /^0x[a-fA-F0-9]{1,16}$/u.test(target.sendWindow)
}

function neutralTarget(target: WindowsNativeTarget): ImTarget {
  return {
    adapterId: target.adapterId,
    architecture: target.architecture,
    imageName: target.imageName,
    publisher: target.publisher,
    identity: {
      platform: 'windows', processId: target.processId,
      processInstanceId: `created:${target.processCreateTimeMs}`,
      targetId: targetId(target), surfaceId: `surface:${target.topLevelWindow.slice(2).toLocaleLowerCase()}`,
      editorId: `editor:${target.editorWindow.slice(2).toLocaleLowerCase()}`,
    },
  }
}

function normalizedError(value: string | undefined, fallback: ImPlatformErrorCode): ImPlatformErrorCode {
  if (value === 'PASSWORD_EDITOR') return 'IM_EDITOR_PASSWORD_PROTECTED'
  if (value === 'PROCESS_IDENTITY_MISMATCH' || value === 'WINDOW_OWNERSHIP_MISMATCH' ||
      value === 'EDITOR_IDENTITY_MISMATCH') return 'IM_TARGET_IDENTITY_MISMATCH'
  if (value === 'TEXT_READ_TIMEOUT' || value === 'TEXT_TOO_LARGE') return 'IM_EDITOR_SNAPSHOT_UNAVAILABLE'
  return fallback
}

export function createWindowsImTextAdapter(options: WindowsImTextAdapterOptions): ImPlatformAdapter {
  const targets = new Map<string, WindowsNativeTarget>()
  const editors = new Map<string, WindowsNativeEditor>()
  const watches = new Map<WatchHandle, string>()
  const interceptions = new Map<InterceptionHandle, { hookId: string; targetId: string; editorId: string }>()
  let nextInterception = 0
  let nextWatch = 0
  let store: OpenStore | undefined

  function nativeTarget(identity: ImTargetIdentity): WindowsNativeTarget | undefined {
    const target = targets.get(identity.targetId)
    if (!target) return undefined
    const expected = neutralTarget(target).identity
    return identity.platform === 'windows' && expected.processId === identity.processId &&
      expected.processInstanceId === identity.processInstanceId && expected.surfaceId === identity.surfaceId &&
      expected.editorId === identity.editorId ? target : undefined
  }

  const adapter: ImPlatformAdapter = {
    platform: 'windows',
    discovery: {
      subscribe(handlers) {
        return options.discovery.subscribe({
          started(target) {
            if (!validNativeTarget(target)) return
            const id = targetId(target)
            targets.set(id, structuredClone(target))
            return handlers.started(neutralTarget(target))
          },
          exited(target) {
            const id = `windows:${target.processId}:${target.processCreateTimeMs}`
            const known = targets.get(id)
            if (!known) return
            const identity = neutralTarget(known).identity
            if (store) options.native.cache.remove(known.processId, known.processCreateTimeMs)
            targets.delete(id)
            editors.delete(identity.editorId)
            return handlers.exited(identity)
          },
        })
      },
    },
    editors: {
      probe(target: ImTarget, _profile: ImApplicationProfile): EditorProbeResult {
        const source = nativeTarget(target.identity)
        if (!source) return { state: 'unsupported', errorCode: 'IM_TARGET_IDENTITY_MISMATCH' }
        // A virtual control sharing a host window has no independently cancellable input boundary.
        if (source.accessible && (source.sendCommandId === 0 || source.editorWindow === source.sendWindow)) {
          return { state: 'unsupported', errorCode: 'IM_EDITOR_UNSUPPORTED' }
        }
        const result = options.native.uia.discover({ processId: source.processId,
          processCreateTimeMs: source.processCreateTimeMs, descriptor: {
            topLevelWindow: source.topLevelWindow, editorWindow: source.editorWindow, sendWindow: source.sendWindow,
            ...(source.editorRuntimeId ? { editorRuntimeId: source.editorRuntimeId } : {}),
          } })
        if (result.state !== 'active' || !result.editor) return { state: result.state === 'degraded' ? 'degraded' : 'unsupported',
          errorCode: normalizedError(result.errorCode, 'IM_EDITOR_UNSUPPORTED') }
        const editor: ImEditor = { ...target.identity, passwordProtected: result.editor.isPassword,
          readableText: !result.editor.isPassword }
        editors.set(editor.editorId, structuredClone(result.editor))
        return { state: result.editor.isPassword ? 'unsupported' : 'active', editor,
          ...(result.editor.isPassword ? { errorCode: 'IM_EDITOR_PASSWORD_PROTECTED' as const } : {}) }
      },
      snapshot(editor) {
        const source = editors.get(editor.editorId)
        if (!source || !nativeTarget(editor)) return { state: 'unsupported', errorCode: 'IM_TARGET_IDENTITY_MISMATCH' }
        const interception = [...interceptions.values()].find(item => item.editorId === editor.editorId)
        if (!interception) return { state: 'degraded', errorCode: 'IM_EDITOR_SNAPSHOT_UNAVAILABLE' }
        const epoch = options.native.hook.contentEpoch(interception.hookId)
        if (epoch === null) return { state: 'degraded', errorCode: 'IM_EDITOR_SNAPSHOT_UNAVAILABLE' }
        const result = options.native.uia.snapshot(source)
        if (options.native.hook.contentEpoch(interception.hookId) !== epoch)
          return { state: 'degraded', errorCode: 'IM_EDITOR_SNAPSHOT_UNAVAILABLE' }
        return result.state === 'active' && typeof result.text === 'string' && result.runtimeId === source.runtimeId
          ? { state: 'active', text: result.text, editorId: editor.editorId, versionToken: String(epoch) }
          : { state: result.state === 'degraded' ? 'degraded' : 'unsupported',
            errorCode: normalizedError(result.errorCode, 'IM_EDITOR_SNAPSHOT_UNAVAILABLE') }
      },
      watch(editor, changed) {
        const source = editors.get(editor.editorId)
        if (!source || !nativeTarget(editor)) return null
        const nativeHandle = options.native.uia.watch(source, () => changed())
        if (!nativeHandle) return null
        const handle = `windows-watch:${++nextWatch}`
        watches.set(handle, nativeHandle)
        return handle
      },
      unwatch(handle) {
        const nativeHandle = watches.get(handle)
        if (!nativeHandle) return false
        watches.delete(handle)
        return options.native.uia.unwatch(nativeHandle)
      },
    },
    interception: {
      install(target, editor, binding) {
        const source = nativeTarget(target.identity)
        const nativeEditor = editors.get(editor.editorId)
        if (!source || !nativeEditor || !store || !nativeTarget(editor) || editor.targetId !== target.identity.targetId)
          return { success: false, errorCode: 'IM_TARGET_IDENTITY_MISMATCH' }
        const result = options.native.hook.install({ hookDllPath: options.hookDlls[source.architecture],
          mappingName: store.mappingName, nonce: store.nonce, sessionId: store.sessionId,
          processId: source.processId, processCreateTimeMs: source.processCreateTimeMs, uiThreadId: source.uiThreadId,
          topLevelWindow: source.topLevelWindow, editorWindow: source.editorWindow, sendWindow: source.sendWindow,
          editorRuntimeId: nativeEditor.runtimeId, policyGeneration: binding.policyGeneration,
          sendCommandId: source.sendCommandId, sendGesture: binding.sendGesture || 'enter',
          failureMode: binding.failureMode || 'audit' })
        if (!result.success || !result.hookId) return { success: false,
          errorCode: result.win32Error === 5 ? 'IM_INTERCEPTION_ACCESS_DENIED' : 'IM_INTERCEPTION_INSTALL_FAILED' }
        const handle = `windows-interception:${++nextInterception}`
        interceptions.set(handle, { hookId: result.hookId, targetId: target.identity.targetId, editorId: editor.editorId })
        return { success: true, handle }
      },
      update(handle, binding) {
        const state = interceptions.get(handle)
        if (!state) return false
        const { versionToken, ...context } = binding
        if (versionToken !== undefined && (!/^\d+$/u.test(versionToken) || !Number.isSafeInteger(Number(versionToken)))) return false
        return options.native.hook.setContext(state.hookId, { ...context,
          ...(versionToken !== undefined ? { expectedEpoch: Number(versionToken) } : {}) })
      },
      remove(handle) {
        const state = interceptions.get(handle)
        if (!state) return { success: false, errorCode: 'IM_INTERCEPTION_INSTALL_FAILED' }
        interceptions.delete(handle)
        const result = options.native.hook.remove(state.hookId)
        return result.success ? { success: true } : { success: false,
          errorCode: result.win32Error === 5 ? 'IM_INTERCEPTION_ACCESS_DENIED' : 'IM_INTERCEPTION_INSTALL_FAILED' }
      },
    },
    verdicts: {
      open(session, capacity) {
        if (!/^S-[0-9-]{3,184}$/u.test(session.sessionPrincipal)) {
          return { success: false, errorCode: 'IM_VERDICT_STORE_UNAVAILABLE' }
        }
        try {
          const created = options.native.cache.create({ sessionId: session.sessionId,
            userSid: session.sessionPrincipal, capacity })
          store = { sessionId: session.sessionId, userSid: session.sessionPrincipal,
            mappingName: created.mappingName, nonce: created.nonce }
          return { success: true }
        } catch { return { success: false, errorCode: 'IM_VERDICT_STORE_UNAVAILABLE' } }
      },
      publish(verdict: ImTextVerdict) {
        const source = nativeTarget(verdict)
        const editor = editors.get(verdict.editorId)
        if (!store || !source || !editor) return false
        return options.native.cache.publish({ schemaVersion: 1, sessionId: store.sessionId,
          processId: source.processId, processCreateTimeMs: source.processCreateTimeMs,
          topLevelWindow: source.topLevelWindow, editorRuntimeId: editor.runtimeId,
          contentRevision: verdict.contentRevision, contentSha256: verdict.contentSha256,
          policyGeneration: verdict.policyGeneration, action: verdict.action, ruleIds: [...verdict.ruleIds],
          ...(verdict.classification ? { classification: structuredClone(verdict.classification) } : {}),
          createdAtMonotonicMs: verdict.createdAtMonotonicMs, expiresAtMonotonicMs: verdict.expiresAtMonotonicMs })
      },
      remove(identity) {
        const source = nativeTarget(identity)
        return !!source && options.native.cache.remove(source.processId, source.processCreateTimeMs)
      },
      close() {
        for (const handle of [...interceptions.keys()]) adapter.interception.remove(handle)
        for (const handle of [...watches.keys()]) adapter.editors.unwatch(handle)
        options.native.cache.close()
        store = undefined
      },
    },
    health() { return { state: 'active', errorCode: null } },
  }
  return adapter
}
