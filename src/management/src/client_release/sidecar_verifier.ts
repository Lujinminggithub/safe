import { createPublicKey, verify, type KeyObject } from 'node:crypto'
import { canonicalJson } from '../policy/canonical_json.ts'
import type { UpgradeSidecar } from './client_release_types.ts'

const SHA256 = /^[a-f0-9]{64}$/u
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const VERSION = /^\d+\.\d+\.\d+(?:[.-]\d+)?$/u
const SIGNATURE = /^[A-Za-z0-9+/]{86}==$/u
const MAX_TTL_MS = 30 * 24 * 60 * 60_000
const FIELDS = ['contentSha256', 'expiresAt', 'installerSha256', 'issuedAt', 'keyId',
  'manifestSha256', 'signature', 'version'] as const

export interface TrustedUpgradeKey {
  usage: 'product_upgrade'
  algorithm: 'ed25519'
  keyId: string
  publicKeyPem: string
}

export interface TrustedUpgradeKeyDocument { version: 1; keys: TrustedUpgradeKey[] }

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

// Detect duplicate object members before JSON.parse discards them. This scanner validates
// JSON string boundaries and tracks keys independently for every nested object.
function rejectDuplicateKeys(text: string): void {
  const stack: Array<{ type: 'object' | 'array'; keys?: Set<string>; expectingKey?: boolean }> = []
  let index = 0
  const whitespace = () => { while (/\s/u.test(text[index] ?? '')) index += 1 }
  const string = (): string => {
    const start = index++
    while (index < text.length) {
      if (text[index] === '\\') { index += 2; continue }
      if (text[index++] === '"') return JSON.parse(text.slice(start, index)) as string
    }
    throw new Error('SIDECAR_JSON_INVALID')
  }
  while (index < text.length) {
    whitespace()
    const char = text[index]
    if (char === '{') { stack.push({ type: 'object', keys: new Set(), expectingKey: true }); index += 1; continue }
    if (char === '[') { stack.push({ type: 'array' }); index += 1; continue }
    if (char === '}' || char === ']') { stack.pop(); index += 1; continue }
    const top = stack.at(-1)
    if (char === '"') {
      const value = string()
      whitespace()
      if (top?.type === 'object' && top.expectingKey && text[index] === ':') {
        if (top.keys!.has(value)) throw new Error('SIDECAR_DUPLICATE_KEY')
        top.keys!.add(value); top.expectingKey = false
      }
      continue
    }
    if (char === ',') { if (top?.type === 'object') top.expectingKey = true; index += 1; continue }
    index += 1
  }
}

function trustedKeys(input: TrustedUpgradeKey[] | TrustedUpgradeKeyDocument): Map<string, KeyObject> {
  const keys = Array.isArray(input) ? input : input.version === 1 ? input.keys : []
  if (keys.length < 1 || keys.length > 8) throw new Error('TRUSTED_UPGRADE_KEYS_INVALID')
  const result = new Map<string, KeyObject>()
  for (const key of keys) {
    if (!object(key) || key.usage !== 'product_upgrade' || key.algorithm !== 'ed25519' ||
        !IDENTIFIER.test(key.keyId) || typeof key.publicKeyPem !== 'string' || result.has(key.keyId)) {
      throw new Error('TRUSTED_UPGRADE_KEYS_INVALID')
    }
    let publicKey: KeyObject
    try { publicKey = createPublicKey(key.publicKeyPem) } catch { throw new Error('TRUSTED_UPGRADE_KEYS_INVALID') }
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('TRUSTED_UPGRADE_KEYS_INVALID')
    result.set(key.keyId, publicKey)
  }
  return result
}

export class SidecarVerifier {
  private readonly keys: Map<string, KeyObject>
  private readonly now: () => number
  constructor(keys: TrustedUpgradeKey[] | TrustedUpgradeKeyDocument, now: () => number = Date.now) {
    this.keys = trustedKeys(keys)
    this.now = now
  }

  verify(serialized: string, installerSha256: string, expectedVersion: string): UpgradeSidecar {
    if (!VERSION.test(expectedVersion)) throw new Error('RELEASE_VERSION_INVALID')
    if (Buffer.byteLength(serialized, 'utf8') > 16_384) throw new Error('SIDECAR_TOO_LARGE')
    rejectDuplicateKeys(serialized)
    let value: unknown
    try { value = JSON.parse(serialized) } catch { throw new Error('SIDECAR_JSON_INVALID') }
    if (!object(value)) throw new Error('SIDECAR_FIELDS_INVALID')
    const names = Object.keys(value).sort()
    if (names.length !== FIELDS.length || names.some((name, index) => name !== [...FIELDS].sort()[index])) {
      throw new Error('SIDECAR_FIELDS_INVALID')
    }
    if (canonicalJson(value) !== serialized) throw new Error('SIDECAR_NON_CANONICAL')
    const sidecar = value as unknown as UpgradeSidecar
    if (!SHA256.test(sidecar.contentSha256) || !SHA256.test(sidecar.installerSha256) ||
        !SHA256.test(sidecar.manifestSha256) || !IDENTIFIER.test(sidecar.keyId) ||
        !SIGNATURE.test(sidecar.signature) || !VERSION.test(sidecar.version)) throw new Error('SIDECAR_INVALID')
    if (sidecar.installerSha256 !== installerSha256) throw new Error('SIDECAR_INSTALLER_HASH_MISMATCH')
    if (sidecar.version !== expectedVersion) throw new Error('SIDECAR_VERSION_MISMATCH')
    const issuedAt = Date.parse(sidecar.issuedAt); const expiresAt = Date.parse(sidecar.expiresAt); const now = this.now()
    if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) || expiresAt <= issuedAt ||
        expiresAt - issuedAt > MAX_TTL_MS) throw new Error('SIDECAR_VALIDITY_INVALID')
    if (now < issuedAt || now >= expiresAt) throw new Error('SIDECAR_EXPIRED')
    const key = this.keys.get(sidecar.keyId)
    if (!key) throw new Error('SIDECAR_SIGNING_KEY_UNKNOWN')
    const unsigned = { ...sidecar } as Partial<UpgradeSidecar>; delete unsigned.signature
    if (!verify(null, Buffer.from(canonicalJson(unsigned)), key, Buffer.from(sidecar.signature, 'base64'))) {
      throw new Error('SIDECAR_SIGNATURE_INVALID')
    }
    return structuredClone(sidecar)
  }
}
