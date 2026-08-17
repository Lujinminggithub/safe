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
}

export interface BrokerAuthorizerOptions {
  now?: () => number
  maintenanceToken?: Buffer | null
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
): string {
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

function createRequestAuth(
  request: Pick<BrokerRequest, 'version' | 'id' | 'method' | 'params'>,
  token: Buffer,
  role: BrokerRequestAuth['role'],
  options: BrokerAuthOptions,
): BrokerRequestAuth {
  if (token.length !== BROKER_AUTH_TOKEN_BYTES) throw new Error('BROKER_AUTH_TOKEN_INVALID')
  const timestampMs = options.nowMs ?? Date.now()
  const nonce = options.nonce ?? randomBytes(BROKER_AUTH_NONCE_BYTES).toString('hex')
  const signature = createHmac('sha256', token)
    .update(signaturePayload(request, role, timestampMs, nonce), 'utf8')
    .digest('hex')
  return { role, timestampMs, nonce, signature }
}

function validHex(value: unknown, bytes: number): value is string {
  return typeof value === 'string' && value.length === bytes * 2 && /^[0-9a-f]+$/.test(value)
}

export class BrokerAuthorizer {
  private readonly consumedNonces = new Map<string, number>()
  private readonly now: () => number

  private readonly maintenanceToken: Buffer | null

  constructor(private readonly token: Buffer | null, options: BrokerAuthorizerOptions = {}) {
    this.now = options.now || Date.now
    this.maintenanceToken = options.maintenanceToken || null
  }

  authorizeWithReason(request: BrokerRequest): BrokerAuthorizationDecision {
    const auth = request?.auth
    const token = auth?.role === 'maintenance_host' ? this.maintenanceToken : this.token
    if (!token || token.length !== BROKER_AUTH_TOKEN_BYTES || !auth ||
        (auth.role !== 'service_internal' && auth.role !== 'maintenance_host') || !Number.isSafeInteger(auth.timestampMs) ||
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
      .update(signaturePayload(request, auth.role, auth.timestampMs, auth.nonce), 'utf8')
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
  if (role === 'service_internal') return !maintenance
  return READONLY_METHODS.has(method) || USER_SCAN_METHODS.has(method)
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
