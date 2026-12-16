import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { BrokerRequest, BrokerRequestAuth, BrokerRole } from './broker_protocol'

export const BROKER_AUTH_TOKEN_BYTES = 32
export const BROKER_AUTH_WINDOW_MS = 60_000
const BROKER_AUTH_NONCE_BYTES = 16
const MAX_REPLAY_ENTRIES = 4_096
const READONLY_METHODS = new Set([
  'agent.summary', 'agent.events', 'agent.computerInfo', 'malware.status', 'malware.scan.tasks',
  'malware.scan.findings', 'malware.quarantine.list', 'web.reputation.status',
  'community.rules.status',
  'im.text.status',
  'cleanup.scan',
]);
const USER_SCAN_METHODS = new Set([
  'malware.scan.start', 'malware.scan.pause', 'malware.scan.resume', 'malware.scan.cancel',
  'malware.finding.review', 'malware.quarantine.restore', 'malware.quarantine.purge',
  'cleanup.execute',
  'cleanup.cancel',
])

export interface BrokerAuthOptions {
  nowMs?: number
  nonce?: string
  sessionId?: number
  userSid?: string
}

export interface BrokerAuthorizerOptions {
  now?: () => number
  maintenanceToken?: Buffer | null
  imSessions?: Array<{ sessionId: number; userSid: string; token: Buffer }>
}

export type BrokerAuthFailure =
  | 'BROKER_AUTH_INVALID'
  | 'BROKER_AUTH_EXPIRED'
  | 'BROKER_AUTH_REPLAY'

export interface BrokerAuthorizationDecision {
  role: BrokerRole
  failure?: BrokerAuthFailure
}

export function brokerAuthTokenPath(): string {
  return process.env.PS_BROKER_AUTH_TOKEN_PATH || join(
    process.env.ProgramData || 'C:\\ProgramData',
    'PersonalSafer', 'broker', 'internal-auth.bin',
  )
}

export function loadBrokerAuthToken(path = brokerAuthTokenPath()): Buffer | null {
  try {
    const token = readFileSync(path)
    return token.length === BROKER_AUTH_TOKEN_BYTES ? token : null
  } catch {
    return null
  }
}

export function maintenanceHostAuthTokenPath(): string {
  return process.env.PS_BROKER_MAINTENANCE_AUTH_TOKEN_PATH || join(
    process.env.ProgramData || 'C:\\ProgramData',
    'PersonalSafer', 'maintenance', 'host-auth.bin',
  )
}

export function loadMaintenanceHostAuthToken(path = maintenanceHostAuthTokenPath()): Buffer | null {
  return loadBrokerAuthToken(path)
}

function byteLengthPrefixed(value: string): string {
  return `${Buffer.byteLength(value, 'utf8')}:${value}`
}

function requestParamsDigest(request: Pick<BrokerRequest, 'params'>): string {
  const serialized = JSON.stringify(request.params ?? null)
  return createHash('sha256').update(serialized, 'utf8').digest('hex')
}

function signaturePayload(
  request: Pick<BrokerRequest, 'version' | 'id' | 'method' | 'params'>,
  role: BrokerRequestAuth['role'],
  timestampMs: number,
  nonce: string,
  session?: { sessionId?: number; userSid?: string },
): string {
  if (role === 'im_session_agent') {
    return [
      'broker-im-auth-v1', String(request.version), byteLengthPrefixed(String(request.id)),
      byteLengthPrefixed(String(request.method)), role, String(session?.sessionId || 0),
      byteLengthPrefixed(String(session?.userSid || '')), String(timestampMs), nonce, requestParamsDigest(request),
    ].join('\n')
  }
  return [
    'broker-auth-v1',
    String(request.version),
    byteLengthPrefixed(String(request.id)),
    byteLengthPrefixed(String(request.method)),
    role,
    String(timestampMs),
    nonce,
    requestParamsDigest(request),
  ].join('\n')
}

export function createBrokerRequestAuth(
  request: Pick<BrokerRequest, 'version' | 'id' | 'method' | 'params'>,
  token: Buffer,
  options: BrokerAuthOptions = {},
): BrokerRequestAuth {
  return createRequestAuth(request, token, 'service_internal', options)
}

export function createMaintenanceHostRequestAuth(
  request: Pick<BrokerRequest, 'version' | 'id' | 'method' | 'params'>,
  token: Buffer,
  options: BrokerAuthOptions = {},
): BrokerRequestAuth {
  return createRequestAuth(request, token, 'maintenance_host', options)
}

export function createImSessionAgentRequestAuth(
  request: Pick<BrokerRequest, 'version' | 'id' | 'method' | 'params'>,
  token: Buffer,
  options: BrokerAuthOptions & { sessionId: number; userSid: string },
): BrokerRequestAuth {
  return createRequestAuth(request, token, 'im_session_agent', options)
}

function createRequestAuth(
  request: Pick<BrokerRequest, 'version' | 'id' | 'method' | 'params'>,
  token: Buffer,
  role: BrokerRequestAuth['role'],
  options: BrokerAuthOptions,
): BrokerRequestAuth {
  if (token.length !== BROKER_AUTH_TOKEN_BYTES) throw new Error('BROKER_AUTH_TOKEN_INVALID')
  const timestampMs = options.nowMs ?? Date.now()
  const nonce = options.nonce ?? randomBytes(BROKER_AUTH_NONCE_BYTES).toString('hex')
  if (role === 'im_session_agent' && (!Number.isSafeInteger(options.sessionId) || Number(options.sessionId) < 1 ||
      typeof options.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(options.userSid))) {
    throw new Error('BROKER_AUTH_SESSION_INVALID')
  }
  const signature = createHmac('sha256', token)
    .update(signaturePayload(request, role, timestampMs, nonce, options), 'utf8')
    .digest('hex')
  return { role, timestampMs, nonce, signature,
    ...(role === 'im_session_agent' ? { sessionId: options.sessionId, userSid: options.userSid } : {}) }
}

function validHex(value: unknown, bytes: number): value is string {
  return typeof value === 'string' && value.length === bytes * 2 && /^[0-9a-f]+$/.test(value)
}

export class BrokerAuthorizer {
  private readonly consumedNonces = new Map<string, number>()
  private readonly now: () => number

  private readonly maintenanceToken: Buffer | null
  private readonly imSessions: Array<{ sessionId: number; userSid: string; token: Buffer }>

  constructor(private readonly token: Buffer | null, options: BrokerAuthorizerOptions = {}) {
    this.now = options.now || Date.now
    this.maintenanceToken = options.maintenanceToken || null
    this.imSessions = options.imSessions || []
  }

  authorizeWithReason(request: BrokerRequest): BrokerAuthorizationDecision {
    const auth = request?.auth
    const imSession = auth?.role === 'im_session_agent' && Number.isSafeInteger(auth.sessionId) &&
      typeof auth.userSid === 'string'
      ? this.imSessions.find(item => item.sessionId === auth.sessionId && item.userSid === auth.userSid)
      : undefined
    const token = auth?.role === 'maintenance_host' ? this.maintenanceToken
      : auth?.role === 'im_session_agent' ? imSession?.token || null : this.token
    if (!token || token.length !== BROKER_AUTH_TOKEN_BYTES || !auth ||
        (auth.role !== 'service_internal' && auth.role !== 'maintenance_host' && auth.role !== 'im_session_agent') ||
        !Number.isSafeInteger(auth.timestampMs) ||
        !validHex(auth.nonce, BROKER_AUTH_NONCE_BYTES) || !validHex(auth.signature, 32)) {
      return { role: 'ui_readonly', failure: 'BROKER_AUTH_INVALID' }
    }
    const now = this.now()
    if (Math.abs(now - auth.timestampMs) > BROKER_AUTH_WINDOW_MS) {
      return { role: 'ui_readonly', failure: 'BROKER_AUTH_EXPIRED' }
    }
    this.pruneExpiredNonces(now)
    if (this.consumedNonces.has(auth.nonce)) {
      return { role: 'ui_readonly', failure: 'BROKER_AUTH_REPLAY' }
    }
    const expected = createHmac('sha256', token)
      .update(signaturePayload(request, auth.role, auth.timestampMs, auth.nonce, auth), 'utf8')
      .digest()
    const actual = Buffer.from(auth.signature, 'hex')
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      return { role: 'ui_readonly', failure: 'BROKER_AUTH_INVALID' }
    }
    this.trimReplayCacheForInsert()
    this.consumedNonces.set(
      auth.nonce,
      Math.max(now, auth.timestampMs) + BROKER_AUTH_WINDOW_MS,
    )
    return { role: auth.role }
  }

  authorize(request: BrokerRequest): BrokerRole {
    return this.authorizeWithReason(request).role
  }

  private pruneExpiredNonces(now: number): void {
    for (const [nonce, expiresAt] of this.consumedNonces) {
      if (expiresAt < now) this.consumedNonces.delete(nonce)
    }
  }

  private trimReplayCacheForInsert(): void {
    while (this.consumedNonces.size >= MAX_REPLAY_ENTRIES) {
      const oldestNonce = this.consumedNonces.keys().next().value
      if (typeof oldestNonce !== 'string') return
      this.consumedNonces.delete(oldestNonce)
    }
  }
}

export function isBrokerMethodAllowed(role: BrokerRole, method: unknown): boolean {
  if (typeof method !== 'string') return false
  const maintenance = method === 'maintenance.uninstall.redeem' ||
    method === 'maintenance.uninstall.verifyOffline' || method === 'maintenance.uninstall.consume' ||
    method === 'maintenance.upgrade.verify' || method === 'maintenance.upgrade.consume'
  if (role === 'maintenance_host') return maintenance
  if (role === 'im_session_agent') return new Set([
    'im.text.bootstrap', 'im.text.policy', 'im.text.audit', 'im.text.health', 'im.text.shutdown', 'endpoint.audit',
  ]).has(method)
  if (role === 'service_internal') return !maintenance
  return READONLY_METHODS.has(method) || USER_SCAN_METHODS.has(method)
}

export function parseImTextAuditParams(value: unknown): {
  schemaVersion: 1; adapterId: string; processId: number; processInstanceId: string
  action: 'allow' | 'audit' | 'block'; contentSha256: string; ruleIds: string[]
  policyGeneration: number; occurredAt: string
} {
  const invalid = (): never => { throw new Error('IM_AUDIT_INVALID') }
  if (!value || typeof value !== 'object' || Array.isArray(value)) invalid()
  const source = value as Record<string, unknown>
  const expected = ['schemaVersion', 'adapterId', 'processId', 'processInstanceId', 'action',
    'contentSha256', 'ruleIds', 'policyGeneration', 'occurredAt'].sort()
  const actual = Object.keys(source).sort()
  if (actual.length !== expected.length || !actual.every((field, index) => field === expected[index]) ||
      source.schemaVersion !== 1 || typeof source.adapterId !== 'string' ||
      !/^[A-Za-z0-9._:-]{1,128}$/u.test(source.adapterId) || !Number.isSafeInteger(source.processId) ||
      Number(source.processId) < 1 || typeof source.processInstanceId !== 'string' ||
      !/^[A-Za-z0-9:._-]{1,128}$/u.test(source.processInstanceId) ||
      !['allow', 'audit', 'block'].includes(String(source.action)) || typeof source.contentSha256 !== 'string' ||
      !/^[a-f0-9]{64}$/u.test(source.contentSha256) || !Array.isArray(source.ruleIds) || source.ruleIds.length > 32 ||
      source.ruleIds.some(item => typeof item !== 'string' || !/^[^\u0000-\u001f\u007f]{1,128}$/u.test(item)) ||
      !Number.isSafeInteger(source.policyGeneration) || Number(source.policyGeneration) < 1 ||
      typeof source.occurredAt !== 'string' || !Number.isFinite(Date.parse(source.occurredAt)) ||
      new Date(source.occurredAt).toISOString() !== source.occurredAt) invalid()
  return structuredClone(source) as any
}

export async function authorizeAndDispatch<T>(
  request: BrokerRequest,
  authorizer: BrokerAuthorizer,
  dispatch: (request: BrokerRequest, role: BrokerRole) => Promise<T>,
): Promise<T> {
  const decision = authorizer.authorizeWithReason(request)
  if (!isBrokerMethodAllowed(decision.role, request?.method)) {
    throw new Error('BROKER_FORBIDDEN', {
      cause: new Error(decision.failure || 'BROKER_AUTH_REQUIRED'),
    })
  }
  return dispatch(request, decision.role)
}
