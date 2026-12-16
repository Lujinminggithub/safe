import type { WindowsNativeEditor } from './types'

export interface WindowsImTextNativeApi {
  monotonicMs(): number
  writeBootstrap(input: { path: string; userSid: string; content: Buffer }): boolean
  cache: {
    create(input: { sessionId: number; userSid: string; capacity: number }): { mappingName: string; nonce: string }
    publish(verdict: {
      schemaVersion: 1; sessionId: number; processId: number; processCreateTimeMs: number
      topLevelWindow: string; editorRuntimeId: string; contentRevision: number; contentSha256: string
      policyGeneration: number; action: 'allow' | 'audit' | 'block'; ruleIds: string[]
      classification?: { label: string; level: number }
      createdAtMonotonicMs: number; expiresAtMonotonicMs: number
    }): boolean
    remove(processId: number, processCreateTimeMs: number): boolean
    close(): void
  }
  uia: {
    enumerateCandidates(processIds?: number[]): Array<{ processId: number; uiThreadId: number; topLevelWindow: string
      editorWindow: string; sendWindow: string; sendCommandId: number; className: string; title: string
      editorRuntimeId?: string; editorPattern?: string; accessible?: boolean
      sendRectangle?: { left: number; top: number; right: number; bottom: number } }>
    discover(input: { processId: number; processCreateTimeMs: number; descriptor: {
      topLevelWindow: string; editorWindow: string; sendWindow: string; editorRuntimeId?: string
    } }): { state: string; editor?: WindowsNativeEditor; errorCode?: string }
    snapshot(editor: WindowsNativeEditor): { state: string; text?: string; runtimeId?: string; errorCode?: string }
    watch(editor: WindowsNativeEditor, callback: (event: { event: string }) => void): string | null
    unwatch(watchId: string): boolean
  }
  hook: {
    contentEpoch(hookId: string): number | null
    install(input: {
      hookDllPath: string; mappingName: string; nonce: string; sessionId: number
      processId: number; processCreateTimeMs: number; uiThreadId: number
      topLevelWindow: string; editorWindow: string; sendWindow: string
      editorRuntimeId: string; policyGeneration: number; sendCommandId: number
      sendGesture?: 'enter' | 'ctrl-enter'; failureMode?: 'audit' | 'block'
    }): { success: boolean; win32Error: number; hookId?: string }
    setContext(hookId: string, input: {
      expectedEpoch?: number
      contentRevision: number; contentSha256: string; policyGeneration?: number
      failureMode?: 'audit' | 'block'
      sendGesture?: 'enter' | 'ctrl-enter'
    }): boolean
    remove(hookId: string): { success: boolean; win32Error: number }
    status(): Array<{ hookId: string; active: boolean; blockedInputs?: number; allowedInputs?: number }>
  }
}
