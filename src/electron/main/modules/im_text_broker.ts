import type { BrokerRequest } from './broker_protocol'
import { parseImTextAuditParams } from './broker_authorization'
import { parseImAdapterHealth, type ImAdapterHealth, type ImTextPolicy } from '../im_text/domain/protocol'

const MAX_AUDIT_EVENTS = 1024
const healthBySession = new Map<number, ImAdapterHealth[]>()
const shutdownSessions = new Set<number>()
const auditEvents: ReturnType<typeof parseImTextAuditParams>[] = []

function exact(value: unknown, fields: string[]): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const actual = Object.keys(value as Record<string, unknown>).sort()
  const expected = [...fields].sort()
  return actual.length === expected.length && actual.every((field, index) => field === expected[index])
}

function authenticatedSession(request: BrokerRequest): { sessionId: number; userSid: string } {
  const auth = request.auth
  if (auth?.role !== 'im_session_agent' || !Number.isSafeInteger(auth.sessionId) || Number(auth.sessionId) < 1 ||
      typeof auth.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(auth.userSid)) {
    throw new Error('IM_SESSION_AUTH_REQUIRED')
  }
  return { sessionId: Number(auth.sessionId), userSid: auth.userSid }
}

function disabledPolicy(): ImTextPolicy {
  return { schemaVersion: 1, enabled: false, failureMode: 'audit', keywords: [], regexPatterns: [],
    dictionaries: [], labels: [], maximumCharacters: 32768, verdictTtlMs: 3000 }
}

export function handleImTextBrokerRequest(request: BrokerRequest, policyGeneration: number, policySource?: unknown): unknown {
  const session = authenticatedSession(request)
  switch (request.method) {
    case 'im.text.bootstrap':
      if (!exact(request.params, [])) throw new Error('IM_BOOTSTRAP_REQUEST_INVALID')
      shutdownSessions.delete(session.sessionId)
      return { schemaVersion: 1, sessionId: session.sessionId, userSid: session.userSid,
        policyGeneration, state: 'ready' }
    case 'im.text.policy':
      if (!exact(request.params, ['knownGeneration']) || !Number.isSafeInteger(request.params.knownGeneration) ||
          Number(request.params.knownGeneration) < 0) throw new Error('IM_POLICY_REQUEST_INVALID')
      return projectImTextConfiguration(policySource, policyGeneration)
    case 'im.text.audit': {
      const event = parseImTextAuditParams(request.params)
      auditEvents.push(event)
      if (auditEvents.length > MAX_AUDIT_EVENTS) auditEvents.splice(0, auditEvents.length - MAX_AUDIT_EVENTS)
      return { accepted: true }
    }
    case 'im.text.health': {
      if (!exact(request.params, ['adapters']) || !Array.isArray(request.params.adapters) ||
          request.params.adapters.length > 64) throw new Error('IM_HEALTH_INVALID')
      const health = request.params.adapters.map(parseImAdapterHealth)
      if (health.some(item => item.platform !== 'windows')) throw new Error('IM_HEALTH_INVALID')
      healthBySession.set(session.sessionId, health)
      return { accepted: true }
    }
    case 'im.text.shutdown':
      if (!exact(request.params, [])) throw new Error('IM_SHUTDOWN_REQUEST_INVALID')
      shutdownSessions.add(session.sessionId)
      healthBySession.delete(session.sessionId)
      return { accepted: true }
    default:
      throw new Error('IM_BROKER_METHOD_INVALID')
  }
}

export function projectImTextConfiguration(source: any, policyGeneration: number): {
  schemaVersion: 1; policyGeneration: number; policy: ImTextPolicy; profiles: any[]
} {
  const application = source?.applicationControl
  const content = source?.fileContentInspection
  const names = Array.isArray(application?.imProcessNames)
    ? application.imProcessNames.filter((item: unknown) => typeof item === 'string' && item.length > 0 && item.length <= 128).slice(0, 16) : []
  const publishers = Array.isArray(application?.imTrustedPublishers)
    ? application.imTrustedPublishers.filter((item: unknown) => typeof item === 'string' && item.length > 0 && item.length <= 256).slice(0, 16) : []
  const enabled = content?.enabled === true && names.length > 0 && publishers.length > 0
  const policy: ImTextPolicy = enabled ? { schemaVersion: 1, enabled: true,
    failureMode: content?.failureMode === 'block' ? 'block' : 'audit',
    keywords: Array.isArray(content?.keywords) ? content.keywords.slice(0, 128) : [],
    regexPatterns: Array.isArray(content?.regexPatterns) ? content.regexPatterns.slice(0, 64) : [],
    dictionaries: Array.isArray(content?.dictionaries) ? content.dictionaries.slice(0, 32).map((item: any) => ({
      id: String(item.id || ''), terms: Array.isArray(item.terms) ? item.terms.slice(0, 256) : [],
      minMatches: Number(item.minMatches) || 1,
    })) : [],
    labels: Array.isArray(content?.labels) ? content.labels.slice(0, 32).map((item: any) => ({
      id: String(item.id || ''), name: String(item.name || ''), level: Number(item.level) || 1,
      patterns: Array.isArray(item.patterns) ? item.patterns.slice(0, 128) : [], minMatches: Number(item.minMatches) || 1,
    })) : [], maximumCharacters: Math.min(32768, Math.max(1, Number(content?.limits?.maxExtractedTextChars) || 32768)),
    verdictTtlMs: 3000 } : disabledPolicy()
  return { schemaVersion: 1, policyGeneration, policy, profiles: enabled ? [{ schemaVersion: 1,
    adapterId: 'managed-im-standard-editor', platforms: ['windows'], process: {
      names, publishers, architectures: ['x86', 'x64'],
    }, capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true } }] : [] }
}

export function getImTextBrokerStatus(): { sessions: Array<{ sessionId: number; adapters: ImAdapterHealth[] }>; auditCount: number } {
  return { sessions: [...healthBySession].map(([sessionId, adapters]) => ({ sessionId,
    adapters: structuredClone(adapters) })), auditCount: auditEvents.length }
}
