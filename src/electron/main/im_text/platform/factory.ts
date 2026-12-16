import type { ImPlatformAdapter } from '../application/ports'
import { createUnsupportedImTextAdapter } from './unsupported_adapter'
import { createWindowsImTextAdapter } from './windows/adapter'
import type { WindowsImTextNativeApi } from './windows/native_contract'
import type { WindowsTargetDiscoverySource } from './windows/types'

export interface ImTextPlatformFactoryInput {
  runtimePlatform: string
  native?: WindowsImTextNativeApi | null
  discovery?: WindowsTargetDiscoverySource | null
  hookDlls?: { x86: string; x64: string } | null
}

function completeNative(value: WindowsImTextNativeApi | null | undefined): value is WindowsImTextNativeApi {
  return !!value && typeof value.cache?.create === 'function' && typeof value.cache?.publish === 'function' &&
    typeof value.monotonicMs === 'function' && typeof value.hook?.contentEpoch === 'function' &&
    typeof value.cache?.remove === 'function' && typeof value.cache?.close === 'function' &&
    typeof value.uia?.watch === 'function' && typeof value.uia?.unwatch === 'function' &&
    typeof value.hook?.remove === 'function' &&
    typeof value.uia?.discover === 'function' && typeof value.uia?.snapshot === 'function' &&
    typeof value.hook?.install === 'function' && typeof value.hook?.setContext === 'function'
}

export function createImTextPlatformAdapter(input: ImTextPlatformFactoryInput): ImPlatformAdapter {
  if (input.runtimePlatform === 'linux') return createUnsupportedImTextAdapter('linux', 'IM_PLATFORM_UNSUPPORTED')
  if (input.runtimePlatform === 'darwin') return createUnsupportedImTextAdapter('macos', 'IM_PLATFORM_UNSUPPORTED')
  if (input.runtimePlatform !== 'win32') throw new Error('IM_PLATFORM_RUNTIME_INVALID')
  if (!completeNative(input.native) || !input.discovery || !input.hookDlls?.x86 || !input.hookDlls.x64) {
    return createUnsupportedImTextAdapter('windows', 'IM_PLATFORM_CAPABILITY_MISSING')
  }
  return createWindowsImTextAdapter({ native: input.native, discovery: input.discovery, hookDlls: input.hookDlls })
}
