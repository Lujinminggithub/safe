import { createHash, createPublicKey, randomUUID, X509Certificate } from 'node:crypto'
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { request } from 'node:https'
import { checkServerIdentity as validateServerIdentity, type PeerCertificate } from 'node:tls'
import { dirname, join } from 'node:path'
import { hostname } from 'node:os'
import { DeviceIdentity } from './device_identity'
import { collectDeviceManagementIdentity, loadOrCreateDeviceManagementId,
  type DeviceManagementIdentityInput } from './device_management_id'
import { parseEnrollmentBootstrap, parseEnrollmentHttpError,
  type EnrollmentBootstrapDocument } from './enrollment_bootstrap'

export type EnrollmentBootstrap = EnrollmentBootstrapDocument
export interface AgentRegistrationState {
  version: 1; tenantId: string; installId: string; deviceId: string; keyId: string; certificatePem: string
  caCertificatePem: string; certificateFingerprintSha256: string; certificateExpiresAt: string
  managementUrl: string; enrolledAt: string
  signingKeys: EnrollmentBootstrap['signingKeys']
  serverTrustAnchorSha256: string
  managementEndpointGeneration?: number
  lastKnownGoodManagement?: {
    managementUrl: string
    serverTrustAnchorSha256: string
    generation: number
  }
  managementRollbackUntil?: string
}

function defaultApplyAcl(path: string): void {
  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  execFileSync(icacls, [path, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', '/C', '/Q'],
    { windowsHide: true, stdio: 'ignore', timeout: 10_000 })
}
interface RegistrationStorageOps {
  applyAcl: (path: string) => void
  syncFile?: (descriptor: number) => void
}
export function atomicWrite(path: string, value: unknown, storage: RegistrationStorageOps = { applyAcl: defaultApplyAcl }): void {
  mkdirSync(dirname(path), { recursive: true })
  const temporary = `${path}.tmp-${process.pid}-${Date.now()}`
  try {
    const descriptor = openSync(temporary, 'wx', 0o600)
    try { writeSync(descriptor, JSON.stringify(value), undefined, 'utf8'); (storage.syncFile ?? fsyncSync)(descriptor) }
    finally { closeSync(descriptor) }
    storage.applyAcl(temporary)
    renameSync(temporary, path)
    syncDirectory(dirname(path))
  } finally { rmSync(temporary, { force: true }) }
}
function syncDirectory(path: string): void {
  const directory = openSync(path, 'r')
  try {
    try { fsyncSync(directory) } catch (error: any) {
      if (process.platform !== 'win32' || error?.code !== 'EPERM') throw error
    }
  } finally { closeSync(directory) }
}
type CertificateChainNode = PeerCertificate & { issuerCertificate?: CertificateChainNode }

function pinnedServerIdentity(trustAnchorSha256: string): (host: string, certificate: PeerCertificate) => Error | undefined {
  return (host, certificate) => {
    const identityError = validateServerIdentity(host, certificate)
    if (identityError) return identityError
    const visited = new Set<string>()
    let current: CertificateChainNode | undefined = certificate as CertificateChainNode
    while (current?.raw?.length) {
      const fingerprint = createHash('sha256').update(current.raw).digest('hex')
      if (fingerprint === trustAnchorSha256) return undefined
      if (visited.has(fingerprint) || !current.issuerCertificate || current.issuerCertificate === current) break
      visited.add(fingerprint)
      current = current.issuerCertificate
    }
    return new Error('ENROLLMENT_TRUST_ANCHOR_MISMATCH')
  }
}
function postJson(url: URL, body: unknown, trustAnchorSha256: string, timeoutMs = 15_000): Promise<Record<string, unknown>> {
  const encoded = Buffer.from(JSON.stringify(body), 'utf8')
  return new Promise((resolve, reject) => {
    const outgoing = request(url, { method: 'POST', timeout: timeoutMs, rejectUnauthorized: true,
      checkServerIdentity: pinnedServerIdentity(trustAnchorSha256),
      headers: { accept: 'application/json', 'content-type': 'application/json', 'content-length': encoded.length } },
    (response) => {
      const chunks: Buffer[] = []; let size = 0
      response.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > 256 * 1024) outgoing.destroy(new Error('ENROLLMENT_RESPONSE_TOO_LARGE'))
        else chunks.push(chunk)
      })
      response.on('end', () => {
        if (response.statusCode !== 201) return reject(parseEnrollmentHttpError(response.statusCode || 0,
          Buffer.concat(chunks)))
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>) }
        catch { reject(new Error('ENROLLMENT_RESPONSE_INVALID')) }
      })
    })
    outgoing.on('timeout', () => outgoing.destroy(new Error('ENROLLMENT_TIMEOUT')))
    outgoing.on('error', reject)
    outgoing.end(encoded)
  })
}

export class AgentEnrollment {
  constructor(private readonly root = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'agent'),
      private readonly identity = new DeviceIdentity(), private readonly storage: RegistrationStorageOps = { applyAcl: defaultApplyAcl },
      private readonly deviceIdentitySource: (tenantId: string) => DeviceManagementIdentityInput =
        collectDeviceManagementIdentity) {}
  registrationPath(): string { return join(this.root, 'registration.json') }
  loadRegistration(): AgentRegistrationState | null {
    let value: unknown
    try { value = JSON.parse(readFileSync(this.registrationPath(), 'utf8')) } catch (error: any) {
      if (error?.code === 'ENOENT') return null
      throw new Error('MANAGEMENT_REGISTRATION_INVALID')
    }
    if (!validRegistration(value)) throw new Error('MANAGEMENT_REGISTRATION_INVALID')
    return value
  }
  writeRegistration(state: AgentRegistrationState): void {
    if (!validRegistration(state)) throw new Error('MANAGEMENT_REGISTRATION_INVALID')
    atomicWrite(this.registrationPath(), state, this.storage)
  }
  updateManagementEndpoint(update: Pick<AgentRegistrationState, 'managementUrl' | 'serverTrustAnchorSha256' |
      'managementEndpointGeneration' | 'lastKnownGoodManagement' | 'managementRollbackUntil'>): AgentRegistrationState {
    const current = this.loadRegistration()
    if (!current) throw new Error('MANAGEMENT_REGISTRATION_NOT_FOUND')
    const next: AgentRegistrationState = { ...current, ...structuredClone(update) }
    this.writeRegistration(next)
    return next
  }
  async enroll(bootstrapDocument: unknown, agentVersion: string): Promise<AgentRegistrationState> {
    const bootstrap = parseEnrollmentBootstrap(typeof bootstrapDocument === 'string'
      ? bootstrapDocument : JSON.stringify(bootstrapDocument))
    const existing = this.loadRegistration()
    if (existing) return existing
    const installId = randomUUID()
    const deviceId = loadOrCreateDeviceManagementId(join(this.root, 'device-management-id.json'),
      this.deviceIdentitySource(bootstrap.tenantId))
    const key = this.identity.ensureKey()
    const csrPem = this.identity.createPkcs10Csr(key.keyId, installId, key.publicKeySpki)
    const publicKeySha256 = createHash('sha256').update(key.publicKeySpki).digest('hex')
    let response: Record<string, unknown>
    try {
      response = await postJson(new URL('/api/v1/agent/enroll', bootstrap.managementUrl), {
        deviceId, csrPem, installationId: installId, deviceName: hostname(), agentVersion, publicKeySha256,
      }, bootstrap.trustAnchorSha256)
    } catch (error) {
      console.warn('[management] direct enrollment failed')
      throw error
    }
    const text = (field: string, maximum = 128): string => {
      const value = response[field]
      if (typeof value !== 'string' || value.length < 1 || value.length > maximum) throw new Error('ENROLLMENT_RESPONSE_INVALID')
      return value
    }
    const certificatePem = text('certificatePem', 64 * 1024)
    const issuedCertificate = new X509Certificate(certificatePem)
    const issuedPublicKey = issuedCertificate.publicKey.export({ format: 'der', type: 'spki' })
    if (!issuedPublicKey.equals(key.publicKeySpki)) throw new Error('ENROLLMENT_CERTIFICATE_KEY_MISMATCH')
    if (text('deviceId') !== deviceId) throw new Error('ENROLLMENT_DEVICE_ID_MISMATCH')
    this.identity.installCertificate(key.keyId, certificatePem)
    const state: AgentRegistrationState = {
      version: 1, tenantId: bootstrap.tenantId, installId, deviceId, keyId: key.keyId, certificatePem,
      caCertificatePem: text('caCertificatePem', 64 * 1024),
      certificateFingerprintSha256: text('fingerprintSha256', 64),
      certificateExpiresAt: new Date(text('expiresAt', 64)).toISOString(), managementUrl: bootstrap.managementUrl,
      enrolledAt: new Date().toISOString(), signingKeys: bootstrap.signingKeys,
      serverTrustAnchorSha256: bootstrap.trustAnchorSha256,
    }
    this.writeRegistration(state)
    return state
  }
}

function httpsOrigin(value: unknown): boolean {
  try { const url = new URL(String(value)); return typeof value === 'string' && url.protocol === 'https:' && url.origin === value &&
    url.pathname === '/' && !url.search && !url.hash && !url.username && !url.password } catch { return false }
}
function iso(value: unknown): boolean { return typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value }
function validRegistration(value: unknown): value is AgentRegistrationState {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) return false
  const v = value as Record<string, any>
  const base = ['version','tenantId','installId','deviceId','keyId','certificatePem','caCertificatePem',
    'certificateFingerprintSha256','certificateExpiresAt','managementUrl','enrolledAt','signingKeys','serverTrustAnchorSha256']
  const optional = ['managementEndpointGeneration','lastKnownGoodManagement','managementRollbackUntil']
  if (Object.keys(v).some((key) => !base.includes(key) && !optional.includes(key)) || base.some((key) => v[key] === undefined)) return false
  const identifier = (item: unknown) => typeof item === 'string' && /^[A-Za-z0-9._:-]{1,128}$/u.test(item)
  const boundedPem = (item: unknown, label: string) => typeof item === 'string' && item.length >= 64 && item.length <= 64 * 1024 &&
    item.startsWith(`-----BEGIN ${label}-----`) && item.includes(`-----END ${label}-----`)
  if (v.version !== 1 || !identifier(v.tenantId) || !identifier(v.installId) || !identifier(v.deviceId) ||
      !identifier(v.keyId) || !boundedPem(v.certificatePem, 'CERTIFICATE') || !boundedPem(v.caCertificatePem, 'CERTIFICATE') ||
      !httpsOrigin(v.managementUrl) || !/^[a-f0-9]{64}$/u.test(v.serverTrustAnchorSha256) ||
      !/^[a-f0-9]{64}$/u.test(v.certificateFingerprintSha256) || !iso(v.certificateExpiresAt) || !iso(v.enrolledAt) ||
      !Array.isArray(v.signingKeys) || v.signingKeys.length < 3 || v.signingKeys.length > 8) return false
  try {
    const deviceCertificate = new X509Certificate(v.certificatePem)
    new X509Certificate(v.caCertificatePem)
    if (deviceCertificate.fingerprint256.replaceAll(':', '').toLowerCase() !== v.certificateFingerprintSha256) return false
  } catch { return false }
  const keyIds = new Set<string>(); const usages = new Set<string>()
  for (const key of v.signingKeys) {
    if (!key || typeof key !== 'object' || Array.isArray(key) || Object.getPrototypeOf(key) !== Object.prototype ||
        Object.keys(key).sort().join(',') !== 'algorithm,keyId,publicKeyPem,usage' || key.algorithm !== 'ed25519' ||
        !['policy', 'task', 'uninstall'].includes(key.usage) || !identifier(key.keyId) || keyIds.has(key.keyId) ||
        usages.has(key.usage) || typeof key.publicKeyPem !== 'string' || key.publicKeyPem.length < 64 ||
        key.publicKeyPem.length > 8192 || !key.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----') ||
        !key.publicKeyPem.includes('-----END PUBLIC KEY-----')) return false
    try {
      const publicKey = createPublicKey(key.publicKeyPem)
      if (publicKey.asymmetricKeyType !== 'ed25519') return false
      publicKey.export({ format: 'der', type: 'spki' })
    } catch { return false }
    keyIds.add(key.keyId); usages.add(key.usage)
  }
  if (!['policy', 'task', 'uninstall'].every((usage) => usages.has(usage))) return false
  if (v.managementEndpointGeneration !== undefined && (!Number.isSafeInteger(v.managementEndpointGeneration) || v.managementEndpointGeneration < 0)) return false
  if (v.lastKnownGoodManagement !== undefined) {
    const lkg = v.lastKnownGoodManagement
    if (!lkg || Object.keys(lkg).sort().join(',') !== 'generation,managementUrl,serverTrustAnchorSha256' ||
        !httpsOrigin(lkg.managementUrl) || !/^[a-f0-9]{64}$/u.test(lkg.serverTrustAnchorSha256) ||
        !Number.isSafeInteger(lkg.generation) || lkg.generation < 0 || !iso(v.managementRollbackUntil)) return false
  } else if (v.managementRollbackUntil !== undefined) return false
  return true
}
