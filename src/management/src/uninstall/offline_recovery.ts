import { createPublicKey, verify, type KeyLike, type KeyObject } from 'node:crypto'
import { canonicalJson } from '../policy/canonical_json.ts'

export const MAX_OFFLINE_RECOVERY_TTL_MS = 24 * 60 * 60_000
const MAX_TOKEN_BYTES = 16_384
const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/u
const KEY_ID_PATTERN = /^offline-[A-Za-z0-9._:-]{1,120}$/u
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u

export interface OfflineRecoveryToken {
  version: 1
  tenantId: string
  deviceId: string
  installationId: string
  scope: 'product_uninstall'
  issuedAt: string
  expiresAt: string
  nonce: string
  reasonDigest: string
  signature: { algorithm: 'ed25519'; keyId: string; value: string }
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort()
  const wanted = [...expected].sort()
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index])
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function validTimestamp(value: string): boolean {
  const milliseconds = Date.parse(value)
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === value
}

function validateLifetime(issuedAt: string, expiresAt: string): void {
  if (!validTimestamp(issuedAt) || !validTimestamp(expiresAt)) throw new Error('OFFLINE_RECOVERY_TTL_INVALID')
  const ttl = Date.parse(expiresAt) - Date.parse(issuedAt)
  if (ttl <= 0 || ttl > MAX_OFFLINE_RECOVERY_TTL_MS) throw new Error('OFFLINE_RECOVERY_TTL_INVALID')
}

export function offlineRecoverySigningPayload(token: OfflineRecoveryToken): Buffer {
  const unsigned = { ...token, signature: {
    algorithm: token.signature.algorithm,
    keyId: token.signature.keyId,
  } }
  return Buffer.from(canonicalJson(unsigned), 'utf8')
}

export function parseOfflineRecoveryToken(serialized: string): OfflineRecoveryToken {
  if (Buffer.byteLength(serialized, 'utf8') > MAX_TOKEN_BYTES) throw new Error('OFFLINE_RECOVERY_TOKEN_TOO_LARGE')
  let value: unknown
  try { value = JSON.parse(serialized) } catch { throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID') }
  if (!isRecord(value) || !exactKeys(value, [
    'version', 'tenantId', 'deviceId', 'installationId', 'scope', 'issuedAt', 'expiresAt',
    'nonce', 'reasonDigest', 'signature',
  ]) || !isRecord(value.signature) || !exactKeys(value.signature, ['algorithm', 'keyId', 'value'])) {
    throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID')
  }
  if (value.version !== 1 || value.scope !== 'product_uninstall' || value.signature.algorithm !== 'ed25519' ||
      typeof value.tenantId !== 'string' || !ID_PATTERN.test(value.tenantId) ||
      typeof value.deviceId !== 'string' || !ID_PATTERN.test(value.deviceId) ||
      typeof value.installationId !== 'string' || !ID_PATTERN.test(value.installationId) ||
      typeof value.issuedAt !== 'string' || typeof value.expiresAt !== 'string' ||
      typeof value.nonce !== 'string' || value.nonce.length < 22 || value.nonce.length > 128 || !BASE64URL_PATTERN.test(value.nonce) ||
      typeof value.reasonDigest !== 'string' || value.reasonDigest.length !== 43 || !BASE64URL_PATTERN.test(value.reasonDigest) ||
      typeof value.signature.keyId !== 'string' || !KEY_ID_PATTERN.test(value.signature.keyId) ||
      typeof value.signature.value !== 'string' || value.signature.value.length !== 86 || !BASE64URL_PATTERN.test(value.signature.value)) {
    throw new Error('OFFLINE_RECOVERY_TOKEN_INVALID')
  }
  validateLifetime(value.issuedAt, value.expiresAt)
  const token = value as unknown as OfflineRecoveryToken
  if (canonicalJson(token) !== serialized) throw new Error('OFFLINE_RECOVERY_TOKEN_NON_CANONICAL')
  return token
}

export function verifyOfflineRecoveryToken(serialized: string, publicKey: KeyLike, now = new Date()): boolean {
  try {
    const token = parseOfflineRecoveryToken(serialized)
    const currentTime = now.getTime()
    if (!Number.isFinite(currentTime) || currentTime < Date.parse(token.issuedAt) ||
        currentTime >= Date.parse(token.expiresAt)) return false
    const key = publicKey instanceof Object && 'asymmetricKeyType' in publicKey
      ? publicKey as KeyObject : createPublicKey(publicKey)
    return key.asymmetricKeyType === 'ed25519' &&
      verify(null, offlineRecoverySigningPayload(token), key, Buffer.from(token.signature.value, 'base64url'))
  } catch {
    return false
  }
}
