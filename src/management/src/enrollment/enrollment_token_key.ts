import { createHmac, hkdfSync } from 'node:crypto'

const TENANT_IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const ENROLLMENT_TOKEN = /^[A-Za-z0-9_-]{43}$/u

function requireHmacKey(key: Buffer): void {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('ENROLLMENT_TOKEN_HMAC_KEY_INVALID')
}

export function deriveEnrollmentTokenHmacKey(masterKey: Buffer, tenantId: string): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error('ENROLLMENT_TOKEN_MASTER_KEY_INVALID')
  if (typeof tenantId !== 'string' || !TENANT_IDENTIFIER.test(tenantId)) {
    throw new Error('ENROLLMENT_TENANT_ID_INVALID')
  }
  const info = Buffer.from(`PersonalSafer/enrollment-token/v1/${tenantId}`, 'utf8')
  return Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0), info, 32))
}

export function enrollmentTokenFingerprint(key: Buffer, token: string): string {
  requireHmacKey(key)
  if (typeof token !== 'string' || !ENROLLMENT_TOKEN.test(token) ||
      Buffer.from(token, 'base64url').toString('base64url') !== token) {
    throw new Error('ENROLLMENT_TOKEN_INVALID')
  }
  return createHmac('sha256', key).update(token, 'utf8').digest('hex')
}
