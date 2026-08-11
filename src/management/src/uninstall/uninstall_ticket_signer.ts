import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto'
import { canonicalJson } from '../policy/canonical_json.ts'

export interface UninstallTicketPayload {
  version: 1
  authorizationId: string
  tenantId: string
  deviceId: string
  installationId: string
  scope: 'product_uninstall'
  issuedAt: string
  expiresAt: string
  nonce: string
}

export interface UninstallTicket extends UninstallTicketPayload {
  signature: { algorithm: 'ed25519'; keyId: string; value: string }
}

export function uninstallTicketSigningPayload(ticket: UninstallTicket): Buffer {
  const unsigned = structuredClone(ticket)
  delete (unsigned.signature as Partial<UninstallTicket['signature']>).value
  return Buffer.from(canonicalJson(unsigned), 'utf8')
}

export class UninstallTicketSigner {
  readonly keyId: string
  readonly publicKeyPem: string
  private readonly privateKey: KeyObject
  private readonly publicKey: KeyObject

  private constructor(keyId: string, privateKey: KeyObject, publicKey: KeyObject) {
    if (!/^[A-Za-z0-9._:-]{3,128}$/u.test(keyId)) throw new Error('UNINSTALL_SIGNING_KEY_ID_INVALID')
    this.keyId = keyId
    this.privateKey = privateKey
    this.publicKey = publicKey
    this.publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  }

  static async generate(keyId: string): Promise<UninstallTicketSigner> {
    const pair = generateKeyPairSync('ed25519')
    return new UninstallTicketSigner(keyId, pair.privateKey, pair.publicKey)
  }

  static fromPrivateKeyPem(keyId: string, pem: string): UninstallTicketSigner {
    const privateKey = createPrivateKey(pem)
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('UNINSTALL_SIGNING_KEY_INVALID')
    return new UninstallTicketSigner(keyId, privateKey, createPublicKey(privateKey))
  }

  sign(payload: UninstallTicketPayload): UninstallTicket {
    const ticket: UninstallTicket = {
      ...payload,
      signature: { algorithm: 'ed25519', keyId: this.keyId, value: '' },
    }
    ticket.signature.value = sign(null, uninstallTicketSigningPayload(ticket), this.privateKey).toString('base64')
    return ticket
  }

  createNonce(): string {
    return randomBytes(32).toString('base64url')
  }

  async verify(ticket: UninstallTicket): Promise<boolean> {
    try {
      return ticket.signature.algorithm === 'ed25519' && ticket.signature.keyId === this.keyId &&
        verify(null, uninstallTicketSigningPayload(ticket), this.publicKey, Buffer.from(ticket.signature.value, 'base64'))
    } catch {
      return false
    }
  }
}
