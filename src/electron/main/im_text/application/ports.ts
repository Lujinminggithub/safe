import type {
  ImAdapterState,
  ImApplicationProfile,
  ImArchitecture,
  ImPlatform,
  ImTargetIdentity,
  ImTextVerdict,
} from '../domain/types'

export type Unsubscribe = () => void
export type WatchHandle = string
export type InterceptionHandle = string
export type ImPlatformErrorCode =
  | 'IM_PLATFORM_UNSUPPORTED'
  | 'IM_PLATFORM_CAPABILITY_MISSING'
  | 'IM_TARGET_IDENTITY_MISMATCH'
  | 'IM_EDITOR_UNSUPPORTED'
  | 'IM_EDITOR_PASSWORD_PROTECTED'
  | 'IM_EDITOR_SNAPSHOT_UNAVAILABLE'
  | 'IM_INTERCEPTION_ACCESS_DENIED'
  | 'IM_INTERCEPTION_INSTALL_FAILED'
  | 'IM_VERDICT_STORE_UNAVAILABLE'

export interface ImTarget {
  adapterId: string
  architecture: ImArchitecture
  imageName: string
  publisher: string
  identity: ImTargetIdentity
}

export interface ImEditor extends ImTargetIdentity {
  passwordProtected: boolean
  readableText: boolean
}

export interface TargetLifecycleHandlers {
  started(target: ImTarget): void | Promise<void>
  exited(identity: ImTargetIdentity): void | Promise<void>
}

export interface TargetDiscoveryPort {
  subscribe(handlers: TargetLifecycleHandlers): Unsubscribe
}

export interface EditorProbeResult {
  state: 'active' | 'unsupported' | 'degraded'
  editor?: ImEditor
  errorCode?: ImPlatformErrorCode
}

export interface EditorSnapshotResult {
  versionToken?: string
  state: 'active' | 'unsupported' | 'degraded'
  text?: string
  editorId?: string
  errorCode?: ImPlatformErrorCode
}

export interface EditorTextPort {
  probe(target: ImTarget, profile: ImApplicationProfile): EditorProbeResult
  snapshot(editor: ImEditor): EditorSnapshotResult
  watch(editor: ImEditor, changed: () => void): WatchHandle | null
  unwatch(handle: WatchHandle): boolean
}

export interface InterceptionBinding {
  versionToken?: string
  policyGeneration: number
  failureMode?: 'audit' | 'block'
  sendGesture?: 'enter' | 'ctrl-enter'
  contentRevision?: number
  contentSha256?: string
}

export interface InterceptionInstallResult {
  success: boolean
  handle?: InterceptionHandle
  errorCode?: ImPlatformErrorCode
}

export interface InterceptionRemoveResult {
  success: boolean
  errorCode?: ImPlatformErrorCode
}

export interface SendInterceptionPort {
  install(target: ImTarget, editor: ImEditor, binding: InterceptionBinding): InterceptionInstallResult
  update(handle: InterceptionHandle, binding: InterceptionBinding & { contentRevision: number; contentSha256: string }): boolean
  remove(handle: InterceptionHandle): InterceptionRemoveResult
}

export interface VerdictStoreOpenResult {
  success: boolean
  errorCode?: ImPlatformErrorCode
}

export interface VerdictStorePort {
  open(session: { sessionId: number; sessionPrincipal: string }, capacity: number): VerdictStoreOpenResult
  publish(verdict: ImTextVerdict): boolean
  remove(identity: ImTargetIdentity): boolean
  close(): void
}

export interface ImPlatformHealth {
  state: ImAdapterState
  errorCode: ImPlatformErrorCode | null
}

export interface ImPlatformAdapter {
  readonly platform: ImPlatform
  readonly discovery: TargetDiscoveryPort
  readonly editors: EditorTextPort
  readonly interception: SendInterceptionPort
  readonly verdicts: VerdictStorePort
  health(): ImPlatformHealth
}
