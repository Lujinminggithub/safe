import { createHash } from 'node:crypto'
import { getAddon } from './native_loader'

export interface DeviceIdentityMetadata {
  keyId: string
  publicKeySpki: Buffer
  nonExportable: true
}

function derLength(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length])
  const bytes: number[] = []
  for (let value = length; value > 0; value >>>= 8) bytes.unshift(value & 0xff)
  return Buffer.from([0x80 | bytes.length, ...bytes])
}
function der(tag: number, value: Buffer): Buffer { return Buffer.concat([Buffer.from([tag]), derLength(value.length), value]) }
function sequence(...values: Buffer[]): Buffer { return der(0x30, Buffer.concat(values)) }
function oid(value: string): Buffer {
  const parts = value.split('.').map(Number)
  if (parts.length < 2 || parts.some((part) => !Number.isSafeInteger(part) || part < 0)) throw new Error('CSR_OID_INVALID')
  const bytes = [parts[0] * 40 + parts[1]]
  for (const part of parts.slice(2)) {
    const encoded = [part & 0x7f]
    for (let remaining = part >>> 7; remaining > 0; remaining >>>= 7) encoded.unshift(0x80 | (remaining & 0x7f))
    bytes.push(...encoded)
  }
  return der(0x06, Buffer.from(bytes))
}
function pem(label: string, value: Buffer): string {
  const base64 = value.toString('base64').match(/.{1,64}/g)?.join('\n') || ''
  return `-----BEGIN ${label}-----\n${base64}\n-----END ${label}-----\n`
}

export class DeviceIdentity {
  private readonly native = getAddon()?.device_identity

  ensureKey(keyName = 'PersonalSafer Device Identity'): DeviceIdentityMetadata {
    if (!this.native) throw new Error('DEVICE_IDENTITY_NATIVE_UNAVAILABLE')
    const result = this.native.ensureKey(keyName)
    if (!result?.nonExportable || !Buffer.isBuffer(result.publicKeySpki)) throw new Error('DEVICE_IDENTITY_EXPORT_POLICY_INVALID')
    return { keyId: result.keyId, publicKeySpki: Buffer.from(result.publicKeySpki), nonExportable: true }
  }

  createPkcs10Csr(keyId: string, installId: string, publicKeySpki: Buffer): string {
    if (!/^[A-Za-z0-9._:-]{3,128}$/u.test(installId) || !Buffer.isBuffer(publicKeySpki) || publicKeySpki.length < 128) {
      throw new Error('DEVICE_CSR_INPUT_INVALID')
    }
    const commonName = sequence(oid('2.5.4.3'), der(0x0c, Buffer.from(installId, 'utf8')))
    const subject = sequence(der(0x31, commonName))
    const requestInfo = sequence(der(0x02, Buffer.from([0])), subject, Buffer.from(publicKeySpki), der(0xa0, Buffer.alloc(0)))
    const digest = createHash('sha256').update(requestInfo).digest()
    const signature = this.native?.signDigest(keyId, digest)
    if (!Buffer.isBuffer(signature) || signature.length < 256) throw new Error('DEVICE_CSR_SIGN_FAILED')
    const algorithm = sequence(oid('1.2.840.113549.1.1.11'), der(0x05, Buffer.alloc(0)))
    return pem('CERTIFICATE REQUEST', sequence(requestInfo, algorithm, der(0x03, Buffer.concat([Buffer.from([0]), signature]))))
  }

  installCertificate(keyId: string, certificatePem: string): void {
    if (!this.native?.installCertificate(keyId, certificatePem)) throw new Error('DEVICE_CERTIFICATE_INSTALL_FAILED')
  }
}
