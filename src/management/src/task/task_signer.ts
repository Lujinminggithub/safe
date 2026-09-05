import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto'
import { canonicalJson } from '../policy/canonical_json.ts'
import type { LeasedTask } from '../repositories/task_repository.ts'
import type { RemoteTaskEnvelope } from '../protocol.ts'

function payload(task: RemoteTaskEnvelope): Buffer {
  const clone = structuredClone(task)
  delete (clone.signature as Partial<typeof clone.signature>).value
  return Buffer.from(canonicalJson(clone), 'utf8')
}

export class TaskSigner {
  readonly keyId: string
  readonly publicKeyPem: string
  private readonly privateKey: KeyObject
  private readonly publicKey: KeyObject

  private constructor(keyId: string, privateKey: KeyObject, publicKey: KeyObject) {
    if (!/^[A-Za-z0-9._:-]{3,128}$/u.test(keyId)) throw new Error('TASK_SIGNING_KEY_ID_INVALID')
    this.keyId = keyId
    this.privateKey = privateKey
    this.publicKey = publicKey
    this.publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString()
  }

  static async generate(keyId: string): Promise<TaskSigner> {
    const pair = generateKeyPairSync('ed25519')
    return new TaskSigner(keyId, pair.privateKey, pair.publicKey)
  }

  static fromPrivateKeyPem(keyId: string, pem: string): TaskSigner {
    const privateKey = createPrivateKey(pem)
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('TASK_SIGNING_KEY_INVALID')
    return new TaskSigner(keyId, privateKey, createPublicKey(privateKey))
  }

  sign(task: LeasedTask, input: { tenantId: string; issuedAt: string }): RemoteTaskEnvelope {
    const envelope: RemoteTaskEnvelope = {
      taskId: task.id,
      tenantId: input.tenantId,
      deviceId: task.deviceId,
      type: task.type,
      issuedAt: input.issuedAt,
      expiresAt: task.expiresAt,
      nonce: task.id,
      requiredPolicyGeneration: task.requiredPolicyGeneration,
      payload: structuredClone(task.payload),
      signature: { algorithm: 'ed25519', keyId: this.keyId, value: '' },
    }
    envelope.signature.value = sign(null, payload(envelope), this.privateKey).toString('base64')
    return envelope
  }

  async verify(task: RemoteTaskEnvelope): Promise<boolean> {
    try {
      return verify(null, payload(task), this.publicKey, Buffer.from(task.signature.value, 'base64'))
    } catch {
      return false
    }
  }
}
