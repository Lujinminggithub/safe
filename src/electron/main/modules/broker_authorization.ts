import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { BrokerRequest, BrokerRequestAuth, BrokerRole } from './broker_protocol'

export const BROKER_AUTH_TOKEN_BYTES = 32
export const BROKER_AUTH_WINDOW_MS = 60_000
const BROKER_AUTH_NONCE_BYTES = 16
const MAX_REPLAY_ENTRIES = 4_096
const READONLY_METHODS = new Set(['agent.summary', 'agent.events'])

export interface BrokerAuthOptions {
  nowMs?: number
  nonce?: string
}

export interface BrokerAuthorizerOptions {
  now?: () => number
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
  if (token.length !== BROKER_AUTH_TOKEN_BYTES) throw new Error('BROKER_AUTH_TOKEN_INVALID')
  const role = 'service_internal' as const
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

  constructor(private readonly token: Buffer | null, options: BrokerAuthorizerOptions = {}) {
    this.now = options.now || Date.now
  }

  authorize(request: BrokerRequest): BrokerRole {
    const auth = request?.auth
    if (!this.token || this.token.length !== BROKER_AUTH_TOKEN_BYTES || !auth ||
        auth.role !== 'service_internal' || !Number.isSafeInteger(auth.timestampMs) ||
        !validHex(auth.nonce, BROKER_AUTH_NONCE_BYTES) || !validHex(auth.signature, 32)) {
      return 'ui_readonly'
    }
    const now = this.now()
    if (Math.abs(now - auth.timestampMs) > BROKER_AUTH_WINDOW_MS) return 'ui_readonly'
    this.pruneConsumedNonces(now)
    if (this.consumedNonces.has(auth.nonce)) return 'ui_readonly'
    const expected = createHmac('sha256', this.token)
      .update(signaturePayload(request, auth.role, auth.timestampMs, auth.nonce), 'utf8')
      .digest()
    const actual = Buffer.from(auth.signature, 'hex')
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return 'ui_readonly'
    this.consumedNonces.set(auth.nonce, now + BROKER_AUTH_WINDOW_MS)
    return 'service_internal'
  }

  private pruneConsumedNonces(now: number): void {
    for (const [nonce, expiresAt] of this.consumedNonces) {
      if (expiresAt < now || this.consumedNonces.size > MAX_REPLAY_ENTRIES) {
        this.consumedNonces.delete(nonce)
      }
    }
  }
}

export function isBrokerMethodAllowed(role: BrokerRole, method: unknown): boolean {
  return role === 'service_internal' || (typeof method === 'string' && READONLY_METHODS.has(method))
}

export async function authorizeAndDispatch<T>(
  request: BrokerRequest,
  authorizer: BrokerAuthorizer,
  dispatch: (request: BrokerRequest, role: BrokerRole) => Promise<T>,
): Promise<T> {
  const role = authorizer.authorize(request)
  if (!isBrokerMethodAllowed(role, request?.method)) throw new Error('BROKER_FORBIDDEN')
  return dispatch(request, role)
}
