import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { generate, generateSecret, verify } from 'otplib'

const AAD = Buffer.from('PersonalSafer:TOTP:v1', 'utf8')
const TOKEN_PATTERN = /^\d{6}$/u
const SECRET_PATTERN = /^[A-Z2-7]{26,256}$/u

function assertMasterKey(masterKey: Buffer): void {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error('TOTP_MASTER_KEY_INVALID')
}

export function generateTotpSecret(): string {
  return generateSecret({ length: 32 })
}

export function createTotpAuthUri(secret: string, accountName: string): string {
  if (!SECRET_PATTERN.test(secret) || typeof accountName !== 'string' || accountName.length < 1 ||
      accountName.length > 128 || /[\u0000-\u001f\u007f]/u.test(accountName)) throw new Error('TOTP_URI_INPUT_INVALID')
  const issuer = 'PersonalSafer'
  const uri = new URL(`otpauth://totp/${encodeURIComponent(`${issuer}:${accountName}`)}`)
  uri.searchParams.set('secret', secret)
  uri.searchParams.set('issuer', issuer)
  uri.searchParams.set('algorithm', 'SHA1')
  uri.searchParams.set('digits', '6')
  uri.searchParams.set('period', '30')
  return uri.toString()
}

export function encryptTotpSecret(secret: string, masterKey: Buffer): string {
  assertMasterKey(masterKey)
  if (typeof secret !== 'string' || secret.length < 26 || secret.length > 256) throw new Error('TOTP_SECRET_INVALID')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv)
  cipher.setAAD(AAD)
  const ciphertext = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()])
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), ciphertext.toString('base64url')].join('.')
}

export function decryptTotpSecret(envelope: string, masterKey: Buffer): string {
  assertMasterKey(masterKey)
  try {
    const [version, encodedIv, encodedTag, encodedCiphertext, extra] = envelope.split('.')
    if (version !== 'v1' || !encodedIv || !encodedTag || !encodedCiphertext || extra !== undefined) {
      throw new Error('format')
    }
    const iv = Buffer.from(encodedIv, 'base64url')
    const tag = Buffer.from(encodedTag, 'base64url')
    const ciphertext = Buffer.from(encodedCiphertext, 'base64url')
    if (iv.length !== 12 || tag.length !== 16 || ciphertext.length < 1 || ciphertext.length > 1024) throw new Error('bounds')
    const decipher = createDecipheriv('aes-256-gcm', masterKey, iv)
    decipher.setAAD(AAD)
    decipher.setAuthTag(tag)
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
    if (plaintext.length < 26 || plaintext.length > 256) throw new Error('plaintext')
    return plaintext
  } catch {
    throw new Error('TOTP_SECRET_DECRYPT_FAILED')
  }
}

export async function createTotpToken(secret: string): Promise<string> {
  return generate({ secret })
}

export async function verifyTotpToken(secret: string, token: string): Promise<boolean> {
  if (!TOKEN_PATTERN.test(token)) return false
  try {
    return (await verify({ secret, token })).valid
  } catch {
    return false
  }
}
