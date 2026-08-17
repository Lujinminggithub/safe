import { createPublicKey, randomBytes, verify, type KeyObject } from 'node:crypto'
import { readFileSync } from 'node:fs'
import type { UninstallReplayStore } from './uninstall_replay_store'

const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const BASE64URL_32 = /^[A-Za-z0-9_-]{43}$/u
const BASE64_ED25519 = /^[A-Za-z0-9+/]{86}==$/u
const MAX_ONLINE_TTL_MS = 10 * 60_000
const MAX_OFFLINE_TTL_MS = 24 * 60 * 60_000
const MAX_PENDING_AUTHORIZATIONS = 1_024
const MAX_MAINTENANCE_AUTHORIZATIONS = 256

export interface TrustedUninstallKey {
  usage: 'uninstall' | 'offline_uninstall'
  algorithm: 'ed25519'
  keyId: string
  publicKeyPem: string
}

interface BoundIdentity {
  tenantId: string
  deviceId: string
  installationId: string
}

interface SignedAuthorization {
  version: 1
  tenantId: string
  deviceId: string
  installationId: string
  scope: 'product_uninstall'
  issuedAt: string
  expiresAt: string
  nonce: string
  signature: { algorithm: 'ed25519'; keyId: string; value: string }
}

export interface OnlineUninstallTicket extends SignedAuthorization {
  authorizationId: string
}

export interface OfflineUninstallToken extends SignedAuthorization {
  reasonDigest: string
}

interface VerifiedAuthorization {
  source: 'online' | 'offline'
  authorizationId: string
  nonce: string
  expiresAt: string
}

export interface UninstallAuthorizationVerifierOptions {
  identity: Partial<BoundIdentity>
  onlineKeys: TrustedUninstallKey[]
  offlineKeys: TrustedUninstallKey[]
  replayStore: UninstallReplayStore
  now?: () => number
  maximumPendingAuthorizations?: number
  maximumMaintenanceAuthorizations?: number
}

export function redeemOnlineWithPreflight(
  verifier: UninstallAuthorizationVerifier,
  redeem: () => Promise<unknown>,
): Promise<{ pendingHandle: string; expiresAt: string }> {
  verifier.prepare()
  return redeem().then((ticket) => verifier.verifyOnline(ticket))
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort()
  const wanted = [...expected].sort()
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index])
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function canonical(value: unknown): string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (!record(value)) throw new Error('UNINSTALL_CANONICAL_VALUE_INVALID')
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}

function validIso(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value
}

function keyMap(keys: TrustedUninstallKey[], usage: TrustedUninstallKey['usage']): Map<string, KeyObject> {
  const result = new Map<string, KeyObject>()
  for (const key of keys) {
    if (!key || key.usage !== usage || key.algorithm !== 'ed25519' || !IDENTIFIER.test(key.keyId) ||
        typeof key.publicKeyPem !== 'string' || key.publicKeyPem.length > 8192 || result.has(key.keyId)) {
      throw new Error('UNINSTALL_TRUSTED_KEY_INVALID')
    }
    const parsed = createPublicKey(key.publicKeyPem)
    if (parsed.asymmetricKeyType !== 'ed25519') throw new Error('UNINSTALL_TRUSTED_KEY_INVALID')
    result.set(key.keyId, parsed)
  }
  return result
}

export function loadTrustedOfflineUninstallKeys(path: string): TrustedUninstallKey[] {
  let serialized: string
  let value: unknown
  try {
    serialized = readFileSync(path, 'utf8')
    value = JSON.parse(serialized)
  } catch {
    throw new Error('UNINSTALL_OFFLINE_KEY_DOCUMENT_INVALID')
  }
  if (!record(value) || !exactKeys(value, ['version', 'keys']) || value.version !== 1 ||
      !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 16 ||
      value.keys.some((key) => !record(key) || !exactKeys(key, ['usage', 'algorithm', 'keyId', 'publicKeyPem']) ||
        key.usage !== 'offline_uninstall' || key.algorithm !== 'ed25519' ||
        typeof key.keyId !== 'string' || !/^offline-[A-Za-z0-9._:-]{1,120}$/u.test(key.keyId) ||
        typeof key.publicKeyPem !== 'string' || key.publicKeyPem.length > 8192)) {
    throw new Error('UNINSTALL_OFFLINE_KEY_DOCUMENT_INVALID')
  }
  if (canonical(value) !== serialized) throw new Error('UNINSTALL_OFFLINE_KEY_DOCUMENT_NON_CANONICAL')
  const keys = value.keys as TrustedUninstallKey[]
  keyMap(keys, 'offline_uninstall')
  return structuredClone(keys)
}

function onlineSigningPayload(ticket: OnlineUninstallTicket): Buffer {
  const unsigned = structuredClone(ticket)
  delete (unsigned.signature as Partial<OnlineUninstallTicket['signature']>).value
  return Buffer.from(canonical(unsigned), 'utf8')
}

function offlineSigningPayload(token: OfflineUninstallToken): Buffer {
  const unsigned = { ...token, signature: { algorithm: token.signature.algorithm, keyId: token.signature.keyId } }
  return Buffer.from(canonical(unsigned), 'utf8')
}

export class UninstallAuthorizationVerifier {
  private readonly identity: BoundIdentity
  private readonly onlineKeys: Map<string, KeyObject>
  private readonly offlineKeys: Map<string, KeyObject>
  private readonly now: () => number
  private readonly pending = new Map<string, VerifiedAuthorization>()
  private readonly pendingByNonce = new Map<string, string>()
  private readonly maintenance = new Map<string, VerifiedAuthorization>()
  private readonly maximumPendingAuthorizations: number
  private readonly maximumMaintenanceAuthorizations: number

  constructor(private readonly options: UninstallAuthorizationVerifierOptions) {
    if (!IDENTIFIER.test(options.identity.tenantId || '')) throw new Error('UNINSTALL_TENANT_ID_REQUIRED')
    if (!IDENTIFIER.test(options.identity.deviceId || '')) throw new Error('UNINSTALL_DEVICE_ID_REQUIRED')
    if (!IDENTIFIER.test(options.identity.installationId || '')) throw new Error('UNINSTALL_INSTALLATION_ID_REQUIRED')
    this.identity = options.identity as BoundIdentity
    this.onlineKeys = keyMap(options.onlineKeys, 'uninstall')
    if (this.onlineKeys.size < 1) throw new Error('UNINSTALL_ONLINE_KEY_REQUIRED')
    this.offlineKeys = keyMap(options.offlineKeys, 'offline_uninstall')
    this.now = options.now || Date.now
    this.maximumPendingAuthorizations = this.requireCapacity(
      options.maximumPendingAuthorizations, MAX_PENDING_AUTHORIZATIONS)
    this.maximumMaintenanceAuthorizations = this.requireCapacity(
      options.maximumMaintenanceAuthorizations, MAX_MAINTENANCE_AUTHORIZATIONS)
  }

  prepare(): void {
    this.options.replayStore.prepare()
  }

  verifyOnline(value: unknown): { pendingHandle: string; expiresAt: string } {
    const ticket = this.parseOnline(value)
    this.verifyBoundFields(ticket, MAX_ONLINE_TTL_MS)
    const key = this.onlineKeys.get(ticket.signature.keyId)
    if (!key) throw new Error('UNINSTALL_SIGNING_KEY_UNKNOWN')
    if (!verify(null, onlineSigningPayload(ticket), key, Buffer.from(ticket.signature.value, 'base64'))) {
      throw new Error('UNINSTALL_SIGNATURE_INVALID')
    }
    return this.remember({ source: 'online', authorizationId: ticket.authorizationId,
      nonce: ticket.nonce, expiresAt: ticket.expiresAt })
  }

  verifyOffline(serialized: string): { pendingHandle: string; expiresAt: string } {
    if (typeof serialized !== 'string' || Buffer.byteLength(serialized, 'utf8') > 16_384) {
      throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID')
    }
    let value: unknown
    try { value = JSON.parse(serialized) } catch { throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID') }
    const token = this.parseOffline(value)
    if (canonical(token) !== serialized) throw new Error('OFFLINE_RECOVERY_TOKEN_NON_CANONICAL')
    this.verifyBoundFields(token, MAX_OFFLINE_TTL_MS)
    const key = this.offlineKeys.get(token.signature.keyId)
    if (!key) throw new Error('UNINSTALL_SIGNING_KEY_UNKNOWN')
    if (!verify(null, offlineSigningPayload(token), key, Buffer.from(token.signature.value, 'base64url'))) {
      throw new Error('UNINSTALL_SIGNATURE_INVALID')
    }
    return this.remember({ source: 'offline', authorizationId: `offline:${token.nonce}`,
      nonce: token.nonce, expiresAt: token.expiresAt })
  }

  consume(pendingHandle: string): { maintenanceHandle: string; expiresAt: string; source: 'online' | 'offline' } {
    this.pruneExpired()
    const authorization = this.pending.get(pendingHandle)
    if (!authorization) throw new Error('UNINSTALL_PENDING_HANDLE_INVALID')
    if (this.maintenance.size >= this.maximumMaintenanceAuthorizations) {
      throw new Error('UNINSTALL_MAINTENANCE_CAPACITY_EXCEEDED')
    }
    this.options.replayStore.consume(authorization.nonce, authorization.expiresAt)
    const maintenanceHandle = randomBytes(32).toString('base64url')
    this.maintenance.set(maintenanceHandle, authorization)
    this.pending.delete(pendingHandle)
    this.pendingByNonce.delete(authorization.nonce)
    return { maintenanceHandle, expiresAt: authorization.expiresAt, source: authorization.source }
  }

  takeMaintenanceHandle(maintenanceHandle: string): VerifiedAuthorization {
    this.pruneExpired()
    const authorization = this.maintenance.get(maintenanceHandle)
    this.maintenance.delete(maintenanceHandle)
    if (!authorization) throw new Error('UNINSTALL_MAINTENANCE_HANDLE_INVALID')
    this.requireCurrent(authorization.expiresAt)
    return structuredClone(authorization)
  }

  private remember(authorization: VerifiedAuthorization): { pendingHandle: string; expiresAt: string } {
    this.pruneExpired()
    if (this.options.replayStore.has(authorization.nonce)) throw new Error('UNINSTALL_AUTHORIZATION_REPLAY')
    const existingHandle = this.pendingByNonce.get(authorization.nonce)
    if (existingHandle) {
      const existing = this.pending.get(existingHandle)
      if (existing) return { pendingHandle: existingHandle, expiresAt: existing.expiresAt }
      this.pendingByNonce.delete(authorization.nonce)
    }
    if (this.pending.size >= this.maximumPendingAuthorizations) {
      throw new Error('UNINSTALL_PENDING_CAPACITY_EXCEEDED')
    }
    const pendingHandle = randomBytes(32).toString('base64url')
    this.pending.set(pendingHandle, authorization)
    this.pendingByNonce.set(authorization.nonce, pendingHandle)
    return { pendingHandle, expiresAt: authorization.expiresAt }
  }

  private pruneExpired(): void {
    const now = this.now()
    for (const [handle, authorization] of this.pending) {
      if (now < Date.parse(authorization.expiresAt)) continue
      this.pending.delete(handle)
      this.pendingByNonce.delete(authorization.nonce)
    }
    for (const [handle, authorization] of this.maintenance) {
      if (now >= Date.parse(authorization.expiresAt)) this.maintenance.delete(handle)
    }
  }

  private requireCapacity(value: number | undefined, maximum: number): number {
    const capacity = value ?? maximum
    if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > maximum) {
      throw new Error('UNINSTALL_AUTHORIZATION_CAPACITY_INVALID')
    }
    return capacity
  }

  private requireCurrent(expiresAt: string): void {
    if (this.now() >= Date.parse(expiresAt)) throw new Error('UNINSTALL_EXPIRED')
  }

  private verifyBoundFields(value: SignedAuthorization, maximumTtlMs: number): void {
    if (value.tenantId !== this.identity.tenantId) throw new Error('UNINSTALL_TENANT_MISMATCH')
    if (value.deviceId !== this.identity.deviceId) throw new Error('UNINSTALL_DEVICE_MISMATCH')
    if (value.installationId !== this.identity.installationId) throw new Error('UNINSTALL_INSTALLATION_MISMATCH')
    if (value.scope !== 'product_uninstall') throw new Error('UNINSTALL_SCOPE_INVALID')
    const issuedAt = Date.parse(value.issuedAt)
    const expiresAt = Date.parse(value.expiresAt)
    if (expiresAt <= issuedAt || expiresAt - issuedAt > maximumTtlMs) throw new Error('UNINSTALL_TTL_INVALID')
    if (this.now() < issuedAt) throw new Error('UNINSTALL_NOT_YET_VALID')
    if (this.now() >= expiresAt) throw new Error('UNINSTALL_EXPIRED')
  }

  private validCommon(value: Record<string, unknown>): boolean {
    return value.version === 1 && typeof value.tenantId === 'string' && IDENTIFIER.test(value.tenantId) &&
      typeof value.deviceId === 'string' && IDENTIFIER.test(value.deviceId) &&
      typeof value.installationId === 'string' && IDENTIFIER.test(value.installationId) &&
      typeof value.scope === 'string' && validIso(value.issuedAt) && validIso(value.expiresAt) &&
      typeof value.nonce === 'string' && BASE64URL_32.test(value.nonce) && record(value.signature) &&
      value.signature.algorithm === 'ed25519' && typeof value.signature.keyId === 'string' &&
      IDENTIFIER.test(value.signature.keyId) && typeof value.signature.value === 'string'
  }

  private parseOnline(value: unknown): OnlineUninstallTicket {
    if (!record(value) || !exactKeys(value, ['version', 'authorizationId', 'tenantId', 'deviceId', 'installationId',
      'scope', 'issuedAt', 'expiresAt', 'nonce', 'signature']) || !record(value.signature) ||
      !exactKeys(value.signature, ['algorithm', 'keyId', 'value']) || !this.validCommon(value) ||
      typeof value.authorizationId !== 'string' || !IDENTIFIER.test(value.authorizationId) ||
      typeof value.signature.value !== 'string' ||
      !BASE64_ED25519.test(value.signature.value)) throw new Error('UNINSTALL_TICKET_INVALID')
    return value as unknown as OnlineUninstallTicket
  }

  private parseOffline(value: unknown): OfflineUninstallToken {
    if (!record(value) || !exactKeys(value, ['version', 'tenantId', 'deviceId', 'installationId', 'scope',
      'issuedAt', 'expiresAt', 'nonce', 'reasonDigest', 'signature']) || !record(value.signature) ||
      !exactKeys(value.signature, ['algorithm', 'keyId', 'value']) || !this.validCommon(value) ||
      typeof value.reasonDigest !== 'string' || !BASE64URL_32.test(value.reasonDigest) ||
      typeof value.signature.value !== 'string' ||
      value.signature.value.length !== 86) {
      throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID')
    }
    if (!/^[A-Za-z0-9_-]{86}$/u.test(value.signature.value)) throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID')
    return value as unknown as OfflineUninstallToken
  }
}
