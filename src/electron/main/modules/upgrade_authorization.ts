import { createHash, createPublicKey, randomBytes, verify, type KeyObject } from 'node:crypto'
import { readFileSync } from 'node:fs'

const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const SHA256 = /^[a-f0-9]{64}$/u
const SIGNATURE = /^[A-Za-z0-9+/]{86}==$/u
const MAX_TTL_MS = 30 * 24 * 60 * 60_000

export interface TrustedUpgradeKey {
  usage: 'product_upgrade'; algorithm: 'ed25519'; keyId: string; publicKeyPem: string
}
interface UpgradeManifest {
  contentSha256: string; expiresAt: string; installationBinding: 'current-installation-required'
  issuedAt: string; keyId: string; signature: string; version: string
}
interface PendingUpgrade { installationId: string; launcherProcessId: number; launcherCreationTime: string
  manifestSha256: string; expiresAt: string; scope: 'product_repair' }
interface UpgradeSidecar { contentSha256: string; expiresAt: string; installerSha256: string
  issuedAt: string; keyId: string; manifestSha256: string; signature: string; version: string }

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}
function canonical(value: unknown): string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (!record(value)) throw new Error('UPGRADE_CANONICAL_VALUE_INVALID')
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}
function parseVersion(value: string): number[] {
  if (!/^\d+\.\d+\.\d+(?:[.-]\d+)?$/u.test(value)) throw new Error('UPGRADE_VERSION_INVALID')
  return value.split(/[.-]/u).map(Number)
}
function newer(candidate: string, current: string): boolean {
  const left = parseVersion(candidate); const right = parseVersion(current)
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    if ((left[index] || 0) !== (right[index] || 0)) return (left[index] || 0) > (right[index] || 0)
  }
  return false
}

export function loadTrustedUpgradeKeys(path: string): TrustedUpgradeKey[] {
  const serialized = readFileSync(path, 'utf8')
  const document = JSON.parse(serialized) as { version?: unknown; keys?: unknown }
  if (canonical(document) !== serialized || document.version !== 1 || !Array.isArray(document.keys) ||
      document.keys.length < 1 || document.keys.length > 8) throw new Error('UPGRADE_TRUST_DOCUMENT_INVALID')
  const keys = document.keys as TrustedUpgradeKey[]
  for (const key of keys) {
    if (!record(key) || key.usage !== 'product_upgrade' || key.algorithm !== 'ed25519' ||
        !IDENTIFIER.test(key.keyId) || typeof key.publicKeyPem !== 'string' ||
        createPublicKey(key.publicKeyPem).asymmetricKeyType !== 'ed25519') throw new Error('UPGRADE_TRUST_DOCUMENT_INVALID')
  }
  return structuredClone(keys)
}

export class UpgradeAuthorizationVerifier {
  private readonly keys: Map<string, KeyObject>
  private readonly pending = new Map<string, PendingUpgrade>()
  constructor(private readonly options: { installationId: string; currentVersion: string
    keys: TrustedUpgradeKey[]; now?: () => number }) {
    if (!IDENTIFIER.test(options.installationId)) throw new Error('UPGRADE_INSTALLATION_ID_REQUIRED')
    parseVersion(options.currentVersion)
    this.keys = new Map(options.keys.map((key) => [key.keyId, createPublicKey(key.publicKeyPem)]))
    if (this.keys.size < 1) throw new Error('UPGRADE_TRUST_KEY_REQUIRED')
  }
  verify(input: { manifest: string; sidecar: string; launcherProcessId: number
      launcherCreationTime: string; manifestSha256: string; payloadSha256: string
      installerSha256: string }): { pendingHandle: string; expiresAt: string } {
    if (!Number.isSafeInteger(input.launcherProcessId) || input.launcherProcessId < 1 ||
        !/^\d{1,20}$/u.test(input.launcherCreationTime) || !SHA256.test(input.manifestSha256) ||
        !SHA256.test(input.payloadSha256) || !SHA256.test(input.installerSha256) ||
        Buffer.byteLength(input.manifest, 'utf8') > 16_384 ||
        createHash('sha256').update(input.manifest).digest('hex') !== input.manifestSha256) {
      throw new Error('UPGRADE_REQUEST_INVALID')
    }
    let value: unknown
    try { value = JSON.parse(input.manifest) } catch { throw new Error('UPGRADE_MANIFEST_INVALID') }
    if (!record(value) || canonical(value) !== input.manifest || Object.keys(value).length !== 7) {
      throw new Error('UPGRADE_MANIFEST_NON_CANONICAL')
    }
    const manifest = value as unknown as UpgradeManifest
    if (!SHA256.test(manifest.contentSha256) || manifest.installationBinding !== 'current-installation-required' ||
        !IDENTIFIER.test(manifest.keyId) || !SIGNATURE.test(manifest.signature) ||
        !newer(manifest.version, this.options.currentVersion)) throw new Error('UPGRADE_MANIFEST_INVALID')
    if (manifest.contentSha256 !== input.payloadSha256) throw new Error('UPGRADE_CONTENT_HASH_MISMATCH')
    const issuedAt = Date.parse(manifest.issuedAt); const expiresAt = Date.parse(manifest.expiresAt)
    const now = (this.options.now || Date.now)()
    if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) || now < issuedAt || now >= expiresAt ||
        expiresAt <= issuedAt || expiresAt - issuedAt > MAX_TTL_MS) throw new Error('UPGRADE_MANIFEST_EXPIRED')
    const key = this.keys.get(manifest.keyId)
    if (!key) throw new Error('UPGRADE_SIGNING_KEY_UNKNOWN')
    const unsigned = { ...manifest } as Partial<UpgradeManifest>; delete unsigned.signature
    if (!verify(null, Buffer.from(canonical(unsigned)), key, Buffer.from(manifest.signature, 'base64'))) {
      throw new Error('UPGRADE_SIGNATURE_INVALID')
    }
    let sidecarValue: unknown
    try { sidecarValue = JSON.parse(input.sidecar) } catch { throw new Error('UPGRADE_SIDECAR_INVALID') }
    if (!record(sidecarValue) || canonical(sidecarValue) !== input.sidecar ||
        Object.keys(sidecarValue).length !== 8) throw new Error('UPGRADE_SIDECAR_NON_CANONICAL')
    const sidecar = sidecarValue as unknown as UpgradeSidecar
    if (!SHA256.test(sidecar.contentSha256) || !SHA256.test(sidecar.installerSha256) ||
        !SHA256.test(sidecar.manifestSha256) || !SIGNATURE.test(sidecar.signature) ||
        sidecar.keyId !== manifest.keyId || sidecar.version !== manifest.version ||
        sidecar.contentSha256 !== input.payloadSha256 || sidecar.installerSha256 !== input.installerSha256 ||
        sidecar.manifestSha256 !== input.manifestSha256) throw new Error('UPGRADE_SIDECAR_INVALID')
    const sidecarIssuedAt = Date.parse(sidecar.issuedAt); const sidecarExpiresAt = Date.parse(sidecar.expiresAt)
    if (!Number.isFinite(sidecarIssuedAt) || !Number.isFinite(sidecarExpiresAt) || now < sidecarIssuedAt ||
        now >= sidecarExpiresAt || sidecarExpiresAt <= sidecarIssuedAt ||
        sidecarExpiresAt - sidecarIssuedAt > MAX_TTL_MS) throw new Error('UPGRADE_SIDECAR_EXPIRED')
    const unsignedSidecar = { ...sidecar } as Partial<UpgradeSidecar>; delete unsignedSidecar.signature
    if (!verify(null, Buffer.from(canonical(unsignedSidecar)), key,
        Buffer.from(sidecar.signature, 'base64'))) throw new Error('UPGRADE_SIDECAR_SIGNATURE_INVALID')
    const pendingHandle = randomBytes(32).toString('base64url')
    this.pending.set(pendingHandle, { installationId: this.options.installationId,
      launcherProcessId: input.launcherProcessId, launcherCreationTime: input.launcherCreationTime,
      manifestSha256: input.manifestSha256, expiresAt: manifest.expiresAt, scope: 'product_repair' })
    return { pendingHandle, expiresAt: manifest.expiresAt }
  }
  consume(pendingHandle: string): { scope: 'product_repair' } {
    const value = this.pending.get(pendingHandle); this.pending.delete(pendingHandle)
    if (!value || Date.now() >= Date.parse(value.expiresAt)) throw new Error('UPGRADE_SESSION_INVALID')
    return { scope: 'product_repair' }
  }
}
