import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto'
import { canonicalJson } from './canonical_json.ts'

export interface SignedPolicyEnvelope {
  signature: { algorithm: 'ed25519'; keyId: string; value: string }
  [key: string]: unknown
}

function signingPayload(envelope: SignedPolicyEnvelope): Buffer {
  const clone = structuredClone(envelope)
  delete (clone.signature as Partial<typeof clone.signature>).value
  return Buffer.from(canonicalJson(clone), 'utf8')
}

export class PolicySigner {
  readonly keyId: string
  readonly publicKeyPem: string
  private readonly privateKey: KeyObject
  private readonly publicKey: KeyObject

  private constructor(keyId: string, privateKey: KeyObject, publicKey: KeyObject) {
    if (!/^[A-Za-z0-9._:-]{3,128}$/u.test(keyId)) throw new Error('POLICY_SIGNING_KEY_ID_INVALID')
    this.keyId = keyId
    this.privateKey = privateKey
    this.publicKey = publicKey
    this.publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  }

  static async generate(keyId: string): Promise<PolicySigner> {
    const pair = generateKeyPairSync('ed25519')
    return new PolicySigner(keyId, pair.privateKey, pair.publicKey)
  }

  static fromPrivateKeyPem(keyId: string, privateKeyPem: string): PolicySigner {
    const privateKey = createPrivateKey(privateKeyPem)
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('POLICY_SIGNING_KEY_INVALID')
    return new PolicySigner(keyId, privateKey, createPublicKey(privateKey))
  }

  signText(value: string): string {
    if (Buffer.byteLength(value, 'utf8') > 4 * 1024 * 1024) throw new Error('POLICY_SIGNING_PAYLOAD_TOO_LARGE')
    return sign(null, Buffer.from(value, 'utf8'), this.privateKey).toString('base64')
  }

  verifyText(value: string, signature: string): boolean {
    try {
      return verify(null, Buffer.from(value, 'utf8'), this.publicKey, Buffer.from(signature, 'base64'))
    } catch {
      return false
    }
  }

  signEnvelope<T extends SignedPolicyEnvelope>(envelope: T): T {
    envelope.signature.value = sign(null, signingPayload(envelope), this.privateKey).toString('base64')
    return envelope
  }

  async verifyEnvelope(envelope: SignedPolicyEnvelope): Promise<boolean> {
    try {
      return verify(null, signingPayload(envelope), this.publicKey, Buffer.from(envelope.signature.value, 'base64'))
    } catch {
      return false
    }
  }
}
