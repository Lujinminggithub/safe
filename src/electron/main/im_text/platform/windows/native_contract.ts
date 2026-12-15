import type { WindowsNativeEditor } from './types'

export interface WindowsImTextNativeApi {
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
    enumerateCandidates(): Array<{ processId: number; uiThreadId: number; topLevelWindow: string
      editorWindow: string; sendWindow: string; sendCommandId: number; className: string; title: string }>
    discover(input: { processId: number; processCreateTimeMs: number; descriptor: {
      topLevelWindow: string; editorWindow: string; sendWindow: string
    } }): { state: string; editor?: WindowsNativeEditor; errorCode?: string }
    snapshot(editor: WindowsNativeEditor): { state: string; text?: string; runtimeId?: string; errorCode?: string }
    watch(editor: WindowsNativeEditor, callback: (event: { event: string }) => void): string | null
    unwatch(watchId: string): boolean
  }
  hook: {
    install(input: {
      hookDllPath: string; mappingName: string; nonce: string; sessionId: number
      processId: number; processCreateTimeMs: number; uiThreadId: number
      topLevelWindow: string; editorWindow: string; sendWindow: string
      editorRuntimeId: string; policyGeneration: number; sendCommandId: number
    }): { success: boolean; win32Error: number; hookId?: string }
    setContext(hookId: string, input: {
      contentRevision: number; contentSha256: string; policyGeneration?: number
    }): boolean
    remove(hookId: string): { success: boolean; win32Error: number }
    status(): Array<{ hookId: string; active: boolean }>
  }
}
