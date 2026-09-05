import { createHash, randomBytes } from 'node:crypto'

export interface SessionCredentials {
  sessionToken: string
  sessionTokenHash: string
  csrfToken: string
  csrfTokenHash: string
}

export function hashOpaqueToken(token: string): string {
  if (typeof token !== 'string' || token.length < 32 || token.length > 4096) throw new Error('OPAQUE_TOKEN_INVALID')
  return createHash('sha256').update(token, 'utf8').digest('hex')
}

export function createSessionCredentials(): SessionCredentials {
  const sessionToken = randomBytes(32).toString('base64url')
  const csrfToken = randomBytes(32).toString('base64url')
  return {
    sessionToken,
    sessionTokenHash: hashOpaqueToken(sessionToken),
    csrfToken,
    csrfTokenHash: hashOpaqueToken(csrfToken),
  }
}
