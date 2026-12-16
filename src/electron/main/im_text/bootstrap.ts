import { ImTextAgent } from './application/agent'
import type { ImTextAgentDependencies } from './application/agent'
import type { ImPlatformAdapter } from './application/ports'
import type { ImApplicationProfile, ImTextPolicy } from './domain/types'
import { createImTextPlatformAdapter } from './platform/factory'
import type { ImTextPlatformFactoryInput } from './platform/factory'

export interface ImAgentBootstrap {
  schemaVersion: 1
  sessionId: number
  userSid: string
  brokerPipe: string
  cacheMappingName: string
  cacheNonce: string
  policyGeneration: number
}

export interface ImTextRuntimeConfiguration {
  policy: ImTextPolicy
  profiles: ImApplicationProfile[]
  debounceMs: number
  maxTargets: number
}

export interface ImTextRuntimeDependencies extends Omit<ImTextAgentDependencies, 'adapter'> {
  runtimePlatform: string
  createAdapter?: (input: ImTextPlatformFactoryInput) => ImPlatformAdapter
  native?: ImTextPlatformFactoryInput['native']
  discovery?: ImTextPlatformFactoryInput['discovery']
  hookDlls?: ImTextPlatformFactoryInput['hookDlls']
}

export interface ImTextAgentRuntime {
  start(): Promise<void>
  stop(): Promise<void>
  status(): ReturnType<ImTextAgent['status']>
  platformHealth(): ReturnType<ImPlatformAdapter['health']>
  updatePolicy(input: { policy: ImTextPolicy; policyGeneration: number; profiles?: ImApplicationProfile[] }): void
}

function exact(value: Record<string, unknown>, fields: string[]): boolean {
  const actual = Object.keys(value).sort()
  const expected = [...fields].sort()
  return actual.length === expected.length && actual.every((field, index) => field === expected[index])
}

export function parseImAgentBootstrap(argument: string): ImAgentBootstrap {
  if (!argument.startsWith('--im-session-agent=')) throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  let value: unknown
  try { value = JSON.parse(Buffer.from(argument.slice(19), 'base64url').toString('utf8')) } catch {
    throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  const source = value as Record<string, unknown>
  if (!exact(source, ['schemaVersion', 'sessionId', 'userSid', 'brokerPipe', 'cacheMappingName', 'cacheNonce', 'policyGeneration']) ||
      source.schemaVersion !== 1 || !Number.isSafeInteger(source.sessionId) || Number(source.sessionId) < 1 ||
      !Number.isSafeInteger(source.policyGeneration) || Number(source.policyGeneration) < 1 ||
      typeof source.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(source.userSid) ||
      typeof source.brokerPipe !== 'string' || !/^\\\\\.\\pipe\\[A-Za-z0-9._-]{1,128}$/u.test(source.brokerPipe) ||
      typeof source.cacheMappingName !== 'string' || !/^Local\\[A-Za-z0-9._\\-]{1,240}$/u.test(source.cacheMappingName) ||
      typeof source.cacheNonce !== 'string' || !/^[a-f0-9]{32}$/u.test(source.cacheNonce)) {
    throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  }
  return structuredClone(source) as unknown as ImAgentBootstrap
}

export function createImTextAgentRuntime(bootstrap: ImAgentBootstrap, configuration: ImTextRuntimeConfiguration,
    dependencies: ImTextRuntimeDependencies): ImTextAgentRuntime {
  const adapter = (dependencies.createAdapter || createImTextPlatformAdapter)({
    runtimePlatform: dependencies.runtimePlatform, native: dependencies.native,
    discovery: dependencies.discovery, hookDlls: dependencies.hookDlls,
  })
  const agent = new ImTextAgent({ sessionId: bootstrap.sessionId, sessionPrincipal: bootstrap.userSid,
    policyGeneration: bootstrap.policyGeneration, policy: configuration.policy, profiles: configuration.profiles,
    debounceMs: configuration.debounceMs, maxTargets: configuration.maxTargets }, {
    adapter, monotonicMs: dependencies.monotonicMs, schedule: dependencies.schedule,
    logger: dependencies.logger, nowIso: dependencies.nowIso, audit: dependencies.audit,
  })
  return { start: () => agent.start(), stop: () => agent.stop(), status: () => agent.status(),
    platformHealth: () => adapter.health(), updatePolicy: input => agent.updatePolicy(input) }
}
