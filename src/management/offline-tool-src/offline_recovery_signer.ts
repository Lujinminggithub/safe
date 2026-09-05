import { createHash, sign, type KeyObject } from 'node:crypto'
import { canonicalJson } from '../src/policy/canonical_json.ts'
import {
  offlineRecoverySigningPayload,
  parseOfflineRecoveryToken,
  type OfflineRecoveryToken,
} from '../src/uninstall/offline_recovery.ts'

export interface CreateOfflineRecoveryTokenInput {
  tenantId: string
  deviceId: string
  installationId: string
  reason: string
  issuedAt: string
  expiresAt: string
  nonce: string
  keyId: string
  privateKey: KeyObject
}

export function createOfflineRecoveryToken(input: CreateOfflineRecoveryTokenInput): string {
  if (input.privateKey.asymmetricKeyType !== 'ed25519') throw new Error('OFFLINE_RECOVERY_KEY_INVALID')
  const reason = input.reason.trim()
  if (reason.length === 0 || reason.length > 512) throw new Error('OFFLINE_RECOVERY_REASON_INVALID')
  const token: OfflineRecoveryToken = {
    version: 1,
    tenantId: input.tenantId,
    deviceId: input.deviceId,
    installationId: input.installationId,
    scope: 'product_uninstall',
    issuedAt: input.issuedAt,
    expiresAt: input.expiresAt,
    nonce: input.nonce,
    reasonDigest: createHash('sha256').update(reason, 'utf8').digest('base64url'),
    signature: { algorithm: 'ed25519', keyId: input.keyId, value: '' },
  }
  token.signature.value = sign(null, offlineRecoverySigningPayload(token), input.privateKey).toString('base64url')
  const serialized = canonicalJson(token)
  parseOfflineRecoveryToken(serialized)
  return serialized
}
