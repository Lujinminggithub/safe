import 'reflect-metadata'
import { createHash, randomBytes, webcrypto } from 'node:crypto'
import {
  BasicConstraintsExtension,
  ExtendedKeyUsage,
  ExtendedKeyUsageExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  PemConverter,
  Pkcs10CertificateRequest,
  SubjectAlternativeNameExtension,
  SubjectKeyIdentifierExtension,
  X509Certificate,
  X509CertificateGenerator,
} from '@peculiar/x509'

const MAX_CSR_BYTES = 16 * 1024
const CERTIFICATE_LIFETIME_MS = 365 * 24 * 60 * 60 * 1000

export interface IssuedDeviceCertificate {
  certificatePem: string
  serialNumber: string
  fingerprintSha256: string
  issuedAt: string
  expiresAt: string
}

export interface DeviceCertificateAuthority {
  readonly caCertificatePem: string
  readonly caFingerprintSha256: string
  issueDeviceCertificate(input: { csrPem: string; installId: string; deviceId: string }): Promise<IssuedDeviceCertificate>
}

export interface PersistentCertificateAuthorityOptions {
  certificatePem: string
  privateKeyPkcs8Pem: string
  now?: () => Date
}

function requireBoundedIdentifier(value: string, code: string): void {
  if (typeof value !== 'string' || value.length < 3 || value.length > 128 || !/^[A-Za-z0-9._:-]+$/u.test(value)) {
    throw new Error(code)
  }
}

function signingParameters(publicAlgorithm: KeyAlgorithm): {
  importAlgorithm: RsaHashedImportParams | EcKeyImportParams
  signingAlgorithm: Algorithm | EcdsaParams
} {
  if (publicAlgorithm.name === 'ECDSA') {
    const curve = (publicAlgorithm as EcKeyAlgorithm).namedCurve
    if (curve !== 'P-384') throw new Error('CA_KEY_ALGORITHM_UNSUPPORTED')
    return {
      importAlgorithm: { name: 'ECDSA', namedCurve: curve },
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-384' },
    }
  }
  if (publicAlgorithm.name === 'RSASSA-PKCS1-v1_5') {
    return {
      importAlgorithm: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' },
      signingAlgorithm: { name: 'RSASSA-PKCS1-v1_5' },
    }
  }
  throw new Error('CA_KEY_ALGORITHM_UNSUPPORTED')
}

function assertDeviceKeyStrength(algorithm: Algorithm): void {
  if (algorithm.name === 'ECDSA') {
    const curve = (algorithm as EcKeyAlgorithm).namedCurve
    if (curve === 'P-256' || curve === 'P-384') return
  }
  if (algorithm.name.startsWith('RSA')) {
    if ((algorithm as RsaKeyAlgorithm).modulusLength >= 3072) return
  }
  throw new Error('CSR_KEY_WEAK_OR_UNSUPPORTED')
}

export async function exportPkcs8Pem(privateKey: CryptoKey): Promise<string> {
  const raw = await webcrypto.subtle.exportKey('pkcs8', privateKey)
  return PemConverter.encode(raw, 'PRIVATE KEY')
}

export class PersistentCertificateAuthority implements DeviceCertificateAuthority {
  readonly caCertificatePem: string
  readonly caFingerprintSha256: string
  private readonly caCertificate: X509Certificate
  private readonly signingKey: CryptoKey
  private readonly signingAlgorithm: Algorithm | EcdsaParams
  private readonly now: () => Date
  private readonly cryptoProvider: Crypto

  private constructor(options: PersistentCertificateAuthorityOptions, certificate: X509Certificate,
      signingKey: CryptoKey, signingAlgorithm: Algorithm | EcdsaParams) {
    this.caCertificatePem = options.certificatePem
    this.caFingerprintSha256 = createHash('sha256').update(Buffer.from(certificate.rawData)).digest('hex')
    this.caCertificate = certificate
    this.signingKey = signingKey
    this.signingAlgorithm = signingAlgorithm
    this.now = options.now ?? (() => new Date())
    this.cryptoProvider = webcrypto as unknown as Crypto
  }

  static async create(options: PersistentCertificateAuthorityOptions): Promise<PersistentCertificateAuthority> {
    if (Buffer.byteLength(options.certificatePem, 'utf8') > 64 * 1024 ||
        Buffer.byteLength(options.privateKeyPkcs8Pem, 'utf8') > 64 * 1024) throw new Error('CA_MATERIAL_INVALID')
    let certificate: X509Certificate
    let keyData: ArrayBuffer
    try {
      certificate = new X509Certificate(options.certificatePem)
      keyData = PemConverter.decodeFirst(options.privateKeyPkcs8Pem)
    } catch {
      throw new Error('CA_MATERIAL_INVALID')
    }
    const parameters = signingParameters(certificate.publicKey.algorithm)
    const constraints = certificate.getExtension(BasicConstraintsExtension)
    if (!(constraints instanceof BasicConstraintsExtension) || !constraints.ca) throw new Error('CA_CERTIFICATE_INVALID')
    let key: CryptoKey
    try {
      key = await webcrypto.subtle.importKey('pkcs8', keyData, parameters.importAlgorithm, false, ['sign']) as unknown as CryptoKey
    } catch {
      throw new Error('CA_PRIVATE_KEY_INVALID')
    }
    const provider = webcrypto as unknown as Crypto
    try {
      const publicKey = await certificate.publicKey.export(parameters.importAlgorithm, ['verify'], provider)
      const probe = randomBytes(32)
      const signature = await provider.subtle.sign(parameters.signingAlgorithm, key, probe)
      if (!await provider.subtle.verify(parameters.signingAlgorithm, publicKey, signature, probe)) {
        throw new Error('CA_KEY_MISMATCH')
      }
    } catch (error) {
      if (error instanceof Error && error.message === 'CA_KEY_MISMATCH') throw error
      throw new Error('CA_KEY_MISMATCH')
    }
    return new PersistentCertificateAuthority(options, certificate, key, parameters.signingAlgorithm)
  }

  async issueDeviceCertificate(input: { csrPem: string; installId: string; deviceId: string }): Promise<IssuedDeviceCertificate> {
    requireBoundedIdentifier(input.installId, 'CSR_INSTALL_ID_INVALID')
    requireBoundedIdentifier(input.deviceId, 'CSR_DEVICE_ID_INVALID')
    if (typeof input.csrPem !== 'string' || Buffer.byteLength(input.csrPem, 'utf8') > MAX_CSR_BYTES) {
      throw new Error('CSR_INVALID')
    }
    let request: Pkcs10CertificateRequest
    try {
      request = new Pkcs10CertificateRequest(input.csrPem)
    } catch {
      throw new Error('CSR_INVALID')
    }
    if (!await request.verify(this.cryptoProvider)) throw new Error('CSR_SIGNATURE_INVALID')
    const commonNames = request.subjectName.getField('CN')
    if (commonNames.length !== 1 || commonNames[0] !== input.installId) throw new Error('CSR_SUBJECT_INVALID')
    assertDeviceKeyStrength(request.publicKey.algorithm)

    const issuedAt = this.now()
    const notBefore = new Date(issuedAt.getTime() - 5 * 60 * 1000)
    const expiresAt = new Date(issuedAt.getTime() + CERTIFICATE_LIFETIME_MS)
    const serial = randomBytes(20)
    serial[0] = (serial[0] ?? 0) & 0x7f
    if (serial[0] === 0) serial[0] = 1
    const certificate = await X509CertificateGenerator.create({
      serialNumber: serial.toString('hex'),
      subject: `CN=${input.deviceId}`,
      issuer: this.caCertificate.subjectName,
      notBefore,
      notAfter: expiresAt,
      publicKey: request.publicKey,
      signingKey: this.signingKey,
      signingAlgorithm: this.signingAlgorithm,
      extensions: [
        new BasicConstraintsExtension(false, undefined, true),
        new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true),
        new ExtendedKeyUsageExtension([ExtendedKeyUsage.clientAuth], true),
        new SubjectAlternativeNameExtension([{ type: 'url', value: `urn:personalsafer:device:${input.deviceId}` }], false),
        await SubjectKeyIdentifierExtension.create(request.publicKey, false, this.cryptoProvider),
      ],
    }, this.cryptoProvider)
    return {
      certificatePem: certificate.toString('pem'),
      serialNumber: certificate.serialNumber,
      fingerprintSha256: createHash('sha256').update(Buffer.from(certificate.rawData)).digest('hex'),
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
    }
  }
}
