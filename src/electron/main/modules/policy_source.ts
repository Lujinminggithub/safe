import { createPublicKey, verify } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { dirname, isAbsolute, join, resolve, sep } from 'node:path'
import { URL } from 'node:url'
import { getPersistedPolicy, normalizePolicy, persistPolicyFromSource, validatePolicy } from './policy_store'
import { EdrEngine } from './edr_engine'
import type { EdrPolicy } from './edr_types'
import { runtimePath } from './runtime'

export interface PolicySourceConfig {
  version: 1
  enabled: boolean
  kind: 'central-http'
  url: string
  pollIntervalSeconds: number
  publicKeyPath: string
  bearerToken?: string
  tenantId?: string
  nodeId?: string
  caPath?: string
  clientCertPath?: string
  clientKeyPath?: string
  timeoutMs?: number
}

export interface SignedPolicyEnvelope {
  version: 1
  policyGeneration: number
  issuedAt: string
  expiresAt?: string
  policy: any
  edrPolicy?: EdrPolicy
  signature: string
}

export interface PolicySourceStatus {
  enabled: boolean
  running: boolean
  lastAttemptAt: string | null
  lastSuccessAt: string | null
  lastError: string | null
  lastGeneration: number | null
  nextPollAt: string | null
  configPath: string
  cachePath: string
}

const MAX_RESPONSE_BYTES = 4 * 1024 * 1024
let timer: ReturnType<typeof setTimeout> | null = null
let sourceConfig: PolicySourceConfig | null = null
let applyPolicyCallback: ((policy: any, edrPolicy?: EdrPolicy) => Promise<void>) | null = null
const status: PolicySourceStatus = {
  enabled: false,
  running: false,
  lastAttemptAt: null,
  lastSuccessAt: null,
  lastError: null,
  lastGeneration: null,
  nextPollAt: null,
  configPath: '',
  cachePath: '',
}

function configDirectory(): string {
  return join(runtimePath('userData'), 'config')
}

function configPath(): string {
  return join(configDirectory(), 'policy-source.json')
}

function cachePath(): string {
  return join(configDirectory(), 'policy-source-cache.json')
}

function canonicalJson(value: any): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  return `{${Object.keys(value).sort().map((key) =>
    `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
}

function signedPayload(envelope: SignedPolicyEnvelope): Buffer {
  return Buffer.from(canonicalJson({
    version: envelope.version,
    policyGeneration: envelope.policyGeneration,
    issuedAt: envelope.issuedAt,
    expiresAt: envelope.expiresAt,
    policy: envelope.policy,
    ...(envelope.edrPolicy === undefined ? {} : { edrPolicy: envelope.edrPolicy }),
  }), 'utf8')
}

function normalizeEnvelopeEdrPolicy(envelope: SignedPolicyEnvelope): EdrPolicy | undefined {
  if (envelope.edrPolicy === undefined) return undefined
  if (Number(envelope.edrPolicy?.policyGeneration) !== envelope.policyGeneration) {
    throw new Error('POLICY_SOURCE_EDR_GENERATION_MISMATCH')
  }
  return new EdrEngine({ policy: envelope.edrPolicy }).getPolicy()
}

function validateEnvelope(envelope: any, config: PolicySourceConfig): SignedPolicyEnvelope {
  if (!envelope || envelope.version !== 1) throw new Error('POLICY_SOURCE_ENVELOPE_VERSION_UNSUPPORTED')
  if (!Number.isInteger(envelope.policyGeneration) || envelope.policyGeneration < 1) {
    throw new Error('POLICY_SOURCE_GENERATION_INVALID')
  }
  if (Number(envelope.policy?.policyGeneration) !== envelope.policyGeneration) {
    throw new Error('POLICY_SOURCE_GENERATION_MISMATCH')
  }
  const issuedAt = Date.parse(envelope.issuedAt)
  if (!Number.isFinite(issuedAt) || issuedAt > Date.now() + 5 * 60_000) {
    throw new Error('POLICY_SOURCE_ISSUED_AT_INVALID')
  }
  if (envelope.expiresAt && Date.parse(envelope.expiresAt) <= Date.now()) {
    throw new Error('POLICY_SOURCE_ENVELOPE_EXPIRED')
  }
  const policyErrors = validatePolicy(envelope.policy)
  if (policyErrors.length) throw new Error(`POLICY_SOURCE_POLICY_INVALID:${policyErrors.join(';')}`)
  normalizeEnvelopeEdrPolicy(envelope as SignedPolicyEnvelope)
  if (!existsSync(config.publicKeyPath)) throw new Error('POLICY_SOURCE_PUBLIC_KEY_MISSING')
  const publicKey = createPublicKey(readFileSync(config.publicKeyPath))
  const algorithm = publicKey.asymmetricKeyType === 'ed25519' ? null : 'RSA-SHA256'
  let signature: Buffer
  try { signature = Buffer.from(String(envelope.signature || ''), 'base64') }
  catch { throw new Error('POLICY_SOURCE_SIGNATURE_INVALID') }
  if (!signature.length || !verify(algorithm, signedPayload(envelope), publicKey, signature)) {
    throw new Error('POLICY_SOURCE_SIGNATURE_INVALID')
  }
  return envelope as SignedPolicyEnvelope
}

function atomicWrite(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true })
  const temporary = `${path}.tmp`
  writeFileSync(temporary, JSON.stringify(value, null, 2), 'utf8')
  renameSync(temporary, path)
}

function normalizeConfig(raw: any): PolicySourceConfig | null {
  if (!raw?.enabled) return null
  if (raw.version !== 1 || raw.kind !== 'central-http') throw new Error('POLICY_SOURCE_CONFIG_INVALID')
  const url = new URL(String(raw.url || ''))
  const loopback = ['localhost', '127.0.0.1', '::1'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error('POLICY_SOURCE_HTTPS_REQUIRED')
  }
  const configuredPublicKeyPath = String(raw.publicKeyPath || '')
  const publicKeyPath = resolve(isAbsolute(configuredPublicKeyPath)
    ? configuredPublicKeyPath
    : join(configDirectory(), configuredPublicKeyPath))
  const trustedDirectory = `${resolve(configDirectory())}${sep}`.toLowerCase()
  if (!publicKeyPath.toLowerCase().startsWith(trustedDirectory)) {
    throw new Error('POLICY_SOURCE_PUBLIC_KEY_MUST_BE_IN_CONFIG_DIRECTORY')
  }
  return {
    version: 1,
    enabled: true,
    kind: 'central-http',
    url: url.toString(),
    pollIntervalSeconds: Math.min(Math.max(Number(raw.pollIntervalSeconds) || 300, 30), 86400),
    publicKeyPath,
    bearerToken: raw.bearerToken ? String(raw.bearerToken) : undefined,
    tenantId: raw.tenantId ? String(raw.tenantId) : undefined,
    nodeId: raw.nodeId ? String(raw.nodeId) : undefined,
    caPath: raw.caPath ? String(raw.caPath) : undefined,
    clientCertPath: raw.clientCertPath ? String(raw.clientCertPath) : undefined,
    clientKeyPath: raw.clientKeyPath ? String(raw.clientKeyPath) : undefined,
    timeoutMs: Math.min(Math.max(Number(raw.timeoutMs) || 15_000, 1_000), 60_000),
  }
}

function loadConfig(): PolicySourceConfig | null {
  status.configPath = configPath()
  status.cachePath = cachePath()
  if (!existsSync(configPath())) return null
  return normalizeConfig(JSON.parse(readFileSync(configPath(), 'utf8')))
}

function tlsFile(path: string | undefined): Buffer | undefined {
  return path ? readFileSync(path) : undefined
}

function fetchEnvelope(config: PolicySourceConfig): Promise<any> {
  const url = new URL(config.url)
  const transport = url.protocol === 'https:' ? httpsRequest : httpRequest
  return new Promise((resolve, reject) => {
    const request = transport(url, {
      method: 'GET',
      headers: {
        accept: 'application/json',
        ...(config.bearerToken ? { authorization: `Bearer ${config.bearerToken}` } : {}),
        ...(config.tenantId ? { 'x-personalsafer-tenant': config.tenantId } : {}),
        ...(config.nodeId ? { 'x-personalsafer-node': config.nodeId } : {}),
      },
      timeout: config.timeoutMs,
      ...(url.protocol === 'https:' ? {
        ca: tlsFile(config.caPath),
        cert: tlsFile(config.clientCertPath),
        key: tlsFile(config.clientKeyPath),
        rejectUnauthorized: true,
      } : {}),
    }, (response) => {
      if (response.statusCode !== 200) {
        response.resume()
        reject(new Error(`POLICY_SOURCE_HTTP_${response.statusCode || 0}`))
        return
      }
      const chunks: Buffer[] = []
      let size = 0
      response.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > MAX_RESPONSE_BYTES) {
          request.destroy(new Error('POLICY_SOURCE_RESPONSE_TOO_LARGE'))
          return
        }
        chunks.push(chunk)
      })
      response.once('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) }
        catch { reject(new Error('POLICY_SOURCE_RESPONSE_INVALID_JSON')) }
      })
    })
    request.once('timeout', () => request.destroy(new Error('POLICY_SOURCE_TIMEOUT')))
    request.once('error', reject)
    request.end()
  })
}

export function restoreCachedPolicyFromSource(): { restored: boolean; generation?: number; edrPolicy?: EdrPolicy; error?: string } {
  try {
    sourceConfig = loadConfig()
    status.enabled = !!sourceConfig
    if (!sourceConfig || !existsSync(cachePath())) return { restored: false }
    const document = JSON.parse(readFileSync(cachePath(), 'utf8'))
    const envelope = validateEnvelope(document.envelope, sourceConfig)
    const result = persistPolicyFromSource(normalizePolicy(envelope.policy))
    status.lastGeneration = envelope.policyGeneration
    return { restored: result.changed, generation: envelope.policyGeneration, edrPolicy: normalizeEnvelopeEdrPolicy(envelope) }
  } catch (error: any) {
    status.lastError = error?.message || String(error)
    return { restored: false, error: status.lastError || undefined }
  }
}

export async function refreshPolicySource(): Promise<PolicySourceStatus> {
  status.lastAttemptAt = new Date().toISOString()
  try {
    sourceConfig = loadConfig()
    status.enabled = !!sourceConfig
    if (!sourceConfig) throw new Error('POLICY_SOURCE_DISABLED')
    const raw = await fetchEnvelope(sourceConfig)
    const envelope = validateEnvelope(raw, sourceConfig)
    const normalized = normalizePolicy(envelope.policy)
    const normalizedEdrPolicy = normalizeEnvelopeEdrPolicy(envelope)
    const current = getPersistedPolicy()
    if (normalized.policyGeneration < current.policyGeneration) {
      throw new Error(`POLICY_ROLLBACK_REJECTED:${normalized.policyGeneration}<${current.policyGeneration}`)
    }
    if (normalized.policyGeneration === current.policyGeneration &&
        JSON.stringify(normalized) !== JSON.stringify(current)) {
      throw new Error(`POLICY_GENERATION_CONFLICT:${normalized.policyGeneration}`)
    }
    if (normalized.policyGeneration > current.policyGeneration && applyPolicyCallback) {
      await applyPolicyCallback(normalized, normalizedEdrPolicy)
    }
    persistPolicyFromSource(normalized)
    atomicWrite(cachePath(), { version: 1, receivedAt: new Date().toISOString(), envelope })
    status.lastSuccessAt = new Date().toISOString()
    status.lastError = null
    status.lastGeneration = envelope.policyGeneration
  } catch (error: any) {
    status.lastError = error?.message || String(error)
  }
  return getPolicySourceStatus()
}

function scheduleNext(): void {
  if (!sourceConfig || !status.running) return
  const delay = sourceConfig.pollIntervalSeconds * 1000
  status.nextPollAt = new Date(Date.now() + delay).toISOString()
  timer = setTimeout(() => {
    void refreshPolicySource().finally(scheduleNext)
  }, delay)
  timer.unref?.()
}

export function startPolicySource(callback: (policy: any, edrPolicy?: EdrPolicy) => Promise<void>): void {
  if (status.running) return
  applyPolicyCallback = callback
  try {
    sourceConfig = loadConfig()
    status.enabled = !!sourceConfig
  } catch (error: any) {
    status.lastError = error?.message || String(error)
    return
  }
  if (!sourceConfig) return
  status.running = true
  void refreshPolicySource().finally(scheduleNext)
}

export function stopPolicySource(): void {
  status.running = false
  status.nextPollAt = null
  applyPolicyCallback = null
  if (timer) clearTimeout(timer)
  timer = null
}

export function getPolicySourceStatus(): PolicySourceStatus {
  return { ...status }
}

export const policyEnvelopeCanonicalPayload = signedPayload
