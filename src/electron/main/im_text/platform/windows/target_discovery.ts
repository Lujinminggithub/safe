import { win32 } from 'node:path'
import type { WindowsNativeTarget, WindowsTargetDiscoverySource } from './types'

export interface WindowsDiscoveryProfile {
  adapterId: string
  processNames: string[]
  publishers: string[]
  architectures: Array<'x86' | 'x64'>
  topLevelClasses: string[]
  titlePatterns: string[]
}

interface WindowCandidate {
  processId: number; uiThreadId: number; topLevelWindow: string; editorWindow: string
  sendWindow: string; sendCommandId: number; className: string; title: string
  editorRuntimeId?: string; editorPattern?: string; accessible?: boolean
  sendRectangle?: { left: number; top: number; right: number; bottom: number }
}

interface ProcessIdentity {
  available: boolean; createTimeMs?: number; imagePath?: string; signatureTrusted?: boolean
  publisher?: string; architecture?: 'x86' | 'x64' | 'arm64'
}

export interface WindowsPollingTargetDiscoveryOptions {
  enumerateCandidates(): WindowCandidate[]
  resolveProcess(processId: number): ProcessIdentity
  profiles: WindowsDiscoveryProfile[]
  schedule(callback: () => void): () => void
}

function includesIgnoreCase(values: string[], value: string): boolean {
  return values.some(item => item.toLocaleLowerCase() === value.toLocaleLowerCase())
}

function titleMatches(patterns: string[], title: string): boolean {
  return patterns.length === 0 || patterns.some(pattern => title.toLocaleLowerCase().includes(pattern.toLocaleLowerCase()))
}

export class WindowsPollingTargetDiscovery implements WindowsTargetDiscoverySource {
  constructor(private readonly options: WindowsPollingTargetDiscoveryOptions) {}

  subscribe(handlers: Parameters<WindowsTargetDiscoverySource['subscribe']>[0]): () => void {
    const active = new Map<string, WindowsNativeTarget>()
    const poll = () => {
      const observed = new Set<string>()
      const seenProcesses = new Set<number>()
      for (const candidate of this.options.enumerateCandidates().slice(0, 512)) {
        if (seenProcesses.has(candidate.processId)) continue
        const identity = this.options.resolveProcess(candidate.processId)
        if (!identity.available || !identity.signatureTrusted || !Number.isSafeInteger(identity.createTimeMs) ||
            Number(identity.createTimeMs) < 1 || !identity.imagePath || !identity.publisher ||
            (identity.architecture !== 'x86' && identity.architecture !== 'x64')) continue
        const imageName = win32.basename(identity.imagePath)
        const profile = this.options.profiles.find(item => includesIgnoreCase(item.processNames, imageName) &&
          includesIgnoreCase(item.publishers, identity.publisher || '') && item.architectures.includes(identity.architecture as any) &&
          (item.topLevelClasses.length === 0 || includesIgnoreCase(item.topLevelClasses, candidate.className)) &&
          titleMatches(item.titlePatterns, candidate.title))
        if (!profile) continue
        seenProcesses.add(candidate.processId)
        const key = `${candidate.processId}:${identity.createTimeMs}`
        observed.add(key)
        const target: WindowsNativeTarget = { adapterId: profile.adapterId, processId: candidate.processId,
          processCreateTimeMs: Number(identity.createTimeMs), architecture: identity.architecture,
          imageName, publisher: identity.publisher, uiThreadId: candidate.uiThreadId,
          topLevelWindow: candidate.topLevelWindow, editorWindow: candidate.editorWindow,
          sendWindow: candidate.sendWindow, sendCommandId: candidate.sendCommandId }
        if (candidate.accessible) Object.assign(target, { editorRuntimeId: candidate.editorRuntimeId,
          editorPattern: candidate.editorPattern, accessible: true, sendRectangle: candidate.sendRectangle })
        const previous = active.get(key)
        if (previous && JSON.stringify(previous) === JSON.stringify(target)) continue
        if (previous) void handlers.exited({ processId: previous.processId, processCreateTimeMs: previous.processCreateTimeMs })
        active.set(key, target)
        void handlers.started(structuredClone(target))
      }
      for (const [key, target] of active) if (!observed.has(key)) {
        active.delete(key)
        void handlers.exited({ processId: target.processId, processCreateTimeMs: target.processCreateTimeMs })
      }
    }
    poll()
    const cancel = this.options.schedule(poll)
    return () => { cancel(); active.clear() }
  }
}
