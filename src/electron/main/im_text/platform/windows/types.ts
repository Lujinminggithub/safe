export interface WindowsNativeTarget {
  adapterId: string
  processId: number
  processCreateTimeMs: number
  architecture: 'x86' | 'x64'
  imageName: string
  publisher: string
  uiThreadId: number
  topLevelWindow: string
  editorWindow: string
  sendWindow: string
  sendCommandId: number
  editorRuntimeId?: string
  editorPattern?: string
  accessible?: boolean
  sendRectangle?: { left: number; top: number; right: number; bottom: number }
}

export interface WindowsTargetDiscoverySource {
  subscribe(handlers: {
    started(target: WindowsNativeTarget): void | Promise<void>
    exited(target: Pick<WindowsNativeTarget, 'processId' | 'processCreateTimeMs'>): void | Promise<void>
  }): () => void
}

export interface WindowsNativeEditor {
  processId: number
  processCreateTimeMs: number
  topLevelWindow: string
  editorWindow: string
  runtimeId: string
  isPassword: boolean
  pattern: string
}
