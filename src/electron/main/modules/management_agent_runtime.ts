import { createPublicKey, verify } from 'node:crypto'
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { AgentEnrollment, type AgentRegistrationState, type EnrollmentBootstrap } from './agent_enrollment'
import { isTerminalEnrollmentError, parseEnrollmentBootstrap } from './enrollment_bootstrap'
import { canonicalManagedPolicyPayload, type ManagedManagementPolicy, type ManagedPolicyEnvelope,
  validateManagedPolicyEnvelope } from './managed_policy'
import { projectManagedPolicyEnvelope, type ManagedPolicyRuntimeProjection } from './managed_policy_runtime'
import { ManagementHttpClient, type NativeManagementTransport } from './management_http'
import { parseRemoteTaskEnvelope, type RemoteTaskEnvelope } from './management_protocol'
import { ManagementEventQueue } from './management_queue'
import { ManagementTaskStore } from './management_tasks'
import { getAddon } from './native_loader'
import { runtimeResourcesPath } from './runtime'

export interface ManagementSigningKey {
  usage: 'policy' | 'task' | 'uninstall'
  algorithm: 'ed25519'
  keyId: string
  publicKeyPem: string
}

export interface ManagementAgentCallbacks {
  applyPolicy(projection: ManagedPolicyRuntimeProjection): Promise<void>
  executeTask(task: RemoteTaskEnvelope): Promise<Record<string, unknown>>
  health(): Promise<{ state: 'protected' | 'protected_offline' | 'attention' | 'repair_required' | 'maintenance';
    policyGeneration: number; payload: Record<string, unknown> }>
}

export interface ManagementAgentRuntimeOptions {
  agentVersion: string
  storageRoot: string
  bootstrapPaths: string[]
  callbacks: ManagementAgentCallbacks
  enrollment?: AgentEnrollment
  transport?: NativeManagementTransport
  initialBackoffMs?: number
  maximumBackoffMs?: number
}

export interface ManagementAgentStatus {
  enabled: boolean
  running: boolean
  lastAttemptAt: string | null
  lastSuccessAt: string | null
  lastError: string | null
  lastGeneration: number | null
}

function canonical(value: unknown): Buffer {
  const encode = (item: unknown): string => {
    if (item === null || typeof item === 'string' || typeof item === 'boolean') return JSON.stringify(item)
    if (typeof item === 'number' && Number.isFinite(item)) return JSON.stringify(item)
    if (Array.isArray(item)) return `[${item.map(encode).join(',')}]`
    if (typeof item !== 'object') throw new Error('MANAGEMENT_CANONICAL_VALUE_INVALID')
    const source = item as Record<string, unknown>
    return `{${Object.keys(source).sort().map((key) => `${JSON.stringify(key)}:${encode(source[key])}`).join(',')}}`
  }
  return Buffer.from(encode(value), 'utf8')
}

function taskPayload(task: RemoteTaskEnvelope): Buffer {
  const clone = structuredClone(task)
  clone.signature.value = ''
  return canonical(clone)
}

function signingKey(registration: AgentRegistrationState, usage: ManagementSigningKey['usage'], keyId: string): string {
  const key = registration.signingKeys.find((item) => item.usage === usage && item.keyId === keyId &&
    item.algorithm === 'ed25519')
  if (!key) throw new Error(`MANAGEMENT_${usage.toUpperCase()}_SIGNING_KEY_UNKNOWN`)
  return key.publicKeyPem
}

function verifyPolicy(registration: AgentRegistrationState, value: unknown): ManagedPolicyEnvelope {
  const envelope = value as ManagedPolicyEnvelope
  const signature = envelope?.signature
  const publicKey = signingKey(registration, 'policy', String(signature?.keyId || ''))
  if (!verify(null, canonicalManagedPolicyPayload(envelope), createPublicKey(publicKey),
      Buffer.from(String(signature?.value || ''), 'base64'))) throw new Error('MANAGEMENT_POLICY_SIGNATURE_INVALID')
  if (envelope.tenantId !== registration.tenantId) throw new Error('MANAGEMENT_POLICY_TENANT_MISMATCH')
  if (envelope.deviceId !== registration.deviceId) throw new Error('MANAGEMENT_POLICY_DEVICE_MISMATCH')
  return envelope
}

type ManagementMigration = NonNullable<ManagedManagementPolicy['migration']>

function exactHttpsOrigin(value: string): string {
  let url: URL
  try { url = new URL(value) } catch { throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_ORIGIN_INVALID') }
  if (url.protocol !== 'https:' || url.origin !== value || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_ORIGIN_INVALID')
  return value
}

export function validateManagementEndpointMigration(value: unknown, policyGeneration: number, currentOrigin: string,
    nowMs: number, acceptedGeneration: number): ManagementMigration {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_INVALID')
  }
  const source = value as Record<string, unknown>
  const fields = ['effectiveAt', 'fromOrigin', 'rollbackUntil', 'toOrigin', 'trustAnchorSha256']
  if (Object.keys(source).sort().join('\0') !== fields.sort().join('\0')) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_FIELDS_INVALID')
  }
  if (!Number.isSafeInteger(policyGeneration) || policyGeneration <= acceptedGeneration) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_GENERATION_REPLAY')
  }
  if (typeof source.fromOrigin !== 'string' || exactHttpsOrigin(source.fromOrigin) !== currentOrigin) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_SOURCE_MISMATCH')
  }
  if (typeof source.toOrigin !== 'string') throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_ORIGIN_INVALID')
  exactHttpsOrigin(source.toOrigin)
  if (source.toOrigin === source.fromOrigin) throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_ORIGIN_UNCHANGED')
  if (typeof source.trustAnchorSha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(source.trustAnchorSha256)) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_TRUST_ANCHOR_INVALID')
  }
  if (typeof source.effectiveAt !== 'string' || typeof source.rollbackUntil !== 'string') {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_WINDOW_INVALID')
  }
  const effectiveAt = Date.parse(source.effectiveAt)
  const rollbackUntil = Date.parse(source.rollbackUntil)
  if (!Number.isFinite(effectiveAt) || !Number.isFinite(rollbackUntil) || effectiveAt > nowMs ||
      rollbackUntil <= nowMs || rollbackUntil <= effectiveAt) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_WINDOW_INVALID')
  }
  return structuredClone(value) as ManagementMigration
}

export async function migrateManagementEndpoint(options: {
  registration: AgentRegistrationState
  enrollment: Pick<AgentEnrollment, 'updateManagementEndpoint'>
  transport: NativeManagementTransport
  envelope: ManagedPolicyEnvelope
  nowMs?: number
}): Promise<AgentRegistrationState> {
  const migration = validateManagementEndpointMigration(options.envelope.management.migration,
    options.envelope.generation, options.registration.managementUrl, options.nowMs ?? Date.now(),
    options.registration.managementEndpointGeneration ?? 0)
  const candidate: AgentRegistrationState = { ...options.registration, managementUrl: migration.toOrigin,
    serverTrustAnchorSha256: migration.trustAnchorSha256 }
  const probe = await new ManagementHttpClient(candidate, options.transport).pullPolicy()
  if (!probe.changed) throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_PROBE_EMPTY')
  const verifiedProbe = verifyPolicy(options.registration, probe.envelope)
  const probeErrors = validateManagedPolicyEnvelope(verifiedProbe, options.nowMs ?? Date.now())
  if (probeErrors.length) throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_PROBE_POLICY_INVALID')
  if (verifiedProbe.tenantId !== options.registration.tenantId || verifiedProbe.deviceId !== options.registration.deviceId ||
      verifiedProbe.generation < options.envelope.generation) {
    throw new Error('MANAGEMENT_ENDPOINT_MIGRATION_PROBE_IDENTITY_INVALID')
  }
  return options.enrollment.updateManagementEndpoint({
    managementUrl: migration.toOrigin,
    serverTrustAnchorSha256: migration.trustAnchorSha256,
    managementEndpointGeneration: verifiedProbe.generation,
    managementRollbackUntil: migration.rollbackUntil,
    lastKnownGoodManagement: {
      managementUrl: options.registration.managementUrl,
      serverTrustAnchorSha256: options.registration.serverTrustAnchorSha256,
      generation: options.registration.managementEndpointGeneration ?? 0,
    },
  })
}

export async function rollbackManagementEndpoint(options: {
  registration: AgentRegistrationState
  enrollment: Pick<AgentEnrollment, 'updateManagementEndpoint'>
  transport: NativeManagementTransport
  nowMs?: number
}): Promise<AgentRegistrationState> {
  const lkg = options.registration.lastKnownGoodManagement
  if (!lkg || !options.registration.managementRollbackUntil ||
      (options.nowMs ?? Date.now()) > Date.parse(options.registration.managementRollbackUntil)) {
    throw new Error('MANAGEMENT_ENDPOINT_ROLLBACK_WINDOW_EXPIRED')
  }
  const candidate = { ...options.registration, managementUrl: lkg.managementUrl,
    serverTrustAnchorSha256: lkg.serverTrustAnchorSha256 }
  const probe = await new ManagementHttpClient(candidate, options.transport).pullPolicy()
  if (!probe.changed) throw new Error('MANAGEMENT_ENDPOINT_ROLLBACK_PROBE_EMPTY')
  const verified = verifyPolicy(options.registration, probe.envelope)
  if (validateManagedPolicyEnvelope(verified, options.nowMs ?? Date.now()).length ||
      verified.tenantId !== options.registration.tenantId || verified.deviceId !== options.registration.deviceId ||
      verified.generation < lkg.generation ||
      verified.generation < (options.registration.managementEndpointGeneration ?? 0)) {
    throw new Error('MANAGEMENT_ENDPOINT_ROLLBACK_PROBE_INVALID')
  }
  return options.enrollment.updateManagementEndpoint({
    managementUrl: lkg.managementUrl,
    serverTrustAnchorSha256: lkg.serverTrustAnchorSha256,
    managementEndpointGeneration: Math.max(options.registration.managementEndpointGeneration ?? 0, verified.generation),
    lastKnownGoodManagement: {
      managementUrl: options.registration.managementUrl,
      serverTrustAnchorSha256: options.registration.serverTrustAnchorSha256,
      generation: options.registration.managementEndpointGeneration ?? 0,
    },
    managementRollbackUntil: options.registration.managementRollbackUntil,
  })
}

function verifyTask(registration: AgentRegistrationState, value: unknown): RemoteTaskEnvelope {
  const task = parseRemoteTaskEnvelope(value)
  if (task.deviceId !== registration.deviceId) throw new Error('MANAGEMENT_TASK_DEVICE_MISMATCH')
  const publicKey = signingKey(registration, 'task', task.signature.keyId)
  if (!verify(null, taskPayload(task), createPublicKey(publicKey), Buffer.from(task.signature.value, 'base64'))) {
    throw new Error('MANAGEMENT_TASK_SIGNATURE_INVALID')
  }
  if (Date.parse(task.expiresAt) <= Date.now()) throw new Error('MANAGEMENT_TASK_EXPIRED')
  return task
}

export class ManagementAgentRuntime {
  private readonly enrollment: AgentEnrollment
  private readonly transport: NativeManagementTransport
  private readonly events: ManagementEventQueue
  private readonly tasks: ManagementTaskStore
  private readonly initialBackoffMs: number
  private readonly maximumBackoffMs: number
  private timer: NodeJS.Timeout | null = null
  private stopped = true
  private backoffMs: number
  private client: ManagementHttpClient | null = null
  private registration: AgentRegistrationState | null = null
  private consecutiveFailures = 0
  private readonly status: ManagementAgentStatus = { enabled: true, running: false, lastAttemptAt: null,
    lastSuccessAt: null, lastError: null, lastGeneration: null }

  constructor(private readonly options: ManagementAgentRuntimeOptions) {
    this.enrollment = options.enrollment ?? new AgentEnrollment(options.storageRoot)
    const native = getAddon()?.management_transport
    if (!options.transport && !native?.request) throw new Error('MANAGEMENT_NATIVE_TRANSPORT_UNAVAILABLE')
    this.transport = options.transport ?? native!
    this.events = new ManagementEventQueue(join(options.storageRoot, 'events.queue.json'))
    this.tasks = new ManagementTaskStore(join(options.storageRoot, 'tasks.state.json'))
    this.initialBackoffMs = options.initialBackoffMs ?? 5_000
    this.maximumBackoffMs = options.maximumBackoffMs ?? 5 * 60_000
    this.backoffMs = this.initialBackoffMs
  }

  start(): void {
    if (!this.stopped) return
    this.stopped = false
    this.status.running = true
    this.schedule(0)
  }

  stop(): void {
    this.stopped = true
    this.status.running = false
    if (this.timer) clearTimeout(this.timer)
    this.timer = null
  }

  private schedule(delayMs: number): void {
    if (this.stopped) return
    this.timer = setTimeout(() => void this.tick(), delayMs)
    this.timer.unref?.()
  }

  private bootstrap(): EnrollmentBootstrap {
    const path = this.options.bootstrapPaths.find((candidate) => existsSync(candidate))
    if (!path) throw new Error('MANAGEMENT_BOOTSTRAP_NOT_FOUND')
    return parseEnrollmentBootstrap(readFileSync(path, 'utf8'))
  }

  private removeBootstrap(path: string): void {
    try { rmSync(path, { force: true }) } catch {}
  }

  private async ensureClient(): Promise<ManagementHttpClient> {
    if (this.client) return this.client
    this.registration = this.enrollment.loadRegistration()
    const bootstrapPath = this.options.bootstrapPaths.find((candidate) => existsSync(candidate))
    if (this.registration) {
      if (bootstrapPath) this.removeBootstrap(bootstrapPath)
    } else {
      if (!bootstrapPath) throw new Error('MANAGEMENT_BOOTSTRAP_NOT_FOUND')
      try {
        this.registration = await this.enrollment.enroll(this.bootstrap(), this.options.agentVersion)
        this.removeBootstrap(bootstrapPath)
      } catch (error) {
        if (isTerminalEnrollmentError(error)) this.removeBootstrap(bootstrapPath)
        throw error
      }
    }
    this.client = new ManagementHttpClient(this.registration, this.transport)
    return this.client
  }

  private async tick(): Promise<void> {
    if (this.stopped) return
    this.status.lastAttemptAt = new Date().toISOString()
    try {
      await this.synchronize()
      this.status.lastSuccessAt = new Date().toISOString()
      this.status.lastError = null
      this.consecutiveFailures = 0
      this.backoffMs = this.initialBackoffMs
      this.schedule(30_000)
    } catch (error: any) {
      const message = String(error?.message || error).slice(0, 512)
      this.consecutiveFailures++
      this.status.lastError = message
      try { this.events.append('management.sync_failed', 'medium', { error: message }) } catch {}
      if (this.consecutiveFailures >= 3 && this.registration?.lastKnownGoodManagement) {
        const current = this.registration
        try {
          this.registration = await rollbackManagementEndpoint({ registration: current, enrollment: this.enrollment,
            transport: this.transport })
          this.client = new ManagementHttpClient(this.registration, this.transport)
          this.events.append('management.endpoint_rollback', 'high', endpointAudit(current,
            this.registration, 'rollback_succeeded'))
          this.consecutiveFailures = 0
        } catch (rollbackError: any) {
          this.events.append('management.endpoint_rollback', 'high', endpointAudit(current, current,
            String(rollbackError?.message || 'rollback_failed').slice(0, 128)))
        }
      }
      console.warn(`[management] synchronization failed: ${message}`)
      const delay = this.backoffMs
      this.backoffMs = Math.min(this.maximumBackoffMs, Math.max(this.initialBackoffMs, this.backoffMs * 2))
      this.schedule(delay)
    }
  }

  async synchronize(): Promise<void> {
    let client = await this.ensureClient()
    const sourceClient = client
    const registration = this.registration!
    const policy = await client.pullPolicy()
    if (policy.changed) {
      const envelope = verifyPolicy(registration, policy.envelope)
      const projection = projectManagedPolicyEnvelope(envelope, this.options.agentVersion)
      if (envelope.management.migration && envelope.generation >
          (registration.managementEndpointGeneration ?? 0)) {
        try {
          this.registration = await migrateManagementEndpoint({ registration, enrollment: this.enrollment,
            transport: this.transport, envelope })
          this.client = new ManagementHttpClient(this.registration, this.transport)
          client = this.client
          this.events.append('management.endpoint_migrated', 'info', endpointAudit(registration,
            this.registration, 'migration_succeeded'))
        } catch (error: any) {
          this.events.append('management.endpoint_migration_failed', 'high', endpointAudit(registration,
            registration, String(error?.message || 'migration_failed').slice(0, 128), envelope.management.migration))
          throw error
        }
      }
      await this.options.callbacks.applyPolicy(projection)
      sourceClient.acknowledgePolicy()
      this.status.lastGeneration = projection.generation
      this.events.append('management.policy_applied', 'info', { generation: projection.generation })
    }
    const health = await this.options.callbacks.health()
    await client.pushHealth({ name: hostname(), agentVersion: this.options.agentVersion, state: health.state,
      policyGeneration: health.policyGeneration, observedAt: new Date().toISOString(), payload: health.payload })
    await this.flushEvents(client)
    for (const value of await client.pullTasks()) await this.processTask(client, verifyTask(registration, value))
  }

  async redeemUninstallAuthorization(code: string): Promise<unknown> {
    if (!/^\d{8}$/u.test(code)) throw new Error('UNINSTALL_AUTHORIZATION_CODE_INVALID')
    const client = await this.ensureClient()
    return client.redeemUninstallAuthorization(this.registration!.installId, code)
  }

  getRegistration(): AgentRegistrationState | null {
    return structuredClone(this.registration || this.enrollment.loadRegistration())
  }

  private async flushEvents(client: ManagementHttpClient): Promise<void> {
    const pending = this.events.pending(256)
    if (pending.length === 0) return
    const result = await client.pushEvents(pending)
    if (result.acknowledgedThrough > 0) this.events.acknowledgeThrough(result.acknowledgedThrough)
  }

  private async processTask(client: ManagementHttpClient, task: RemoteTaskEnvelope): Promise<void> {
    if (task.requiredPolicyGeneration > (await this.options.callbacks.health()).policyGeneration) {
      throw new Error('MANAGEMENT_TASK_POLICY_GENERATION_UNAVAILABLE')
    }
    const state = this.tasks.begin(task.taskId, task.nonce)
    if (state === 'running') return
    if (state === 'completed') {
      const existing = this.tasks.result(task.taskId)!
      await client.pushTaskResult(task.taskId, { taskId: task.taskId, status: existing.status,
        result: existing.result, completedAt: existing.updatedAt })
      return
    }
    let status: 'succeeded' | 'failed' = 'succeeded'
    let result: Record<string, unknown>
    try { result = await this.options.callbacks.executeTask(task) }
    catch (error: any) { status = 'failed'; result = { error: String(error?.message || error).slice(0, 512) } }
    this.tasks.complete(task.taskId, task.nonce, status, result)
    await client.pushTaskResult(task.taskId, { taskId: task.taskId, status, result, completedAt: new Date().toISOString() })
    this.events.append('management.task_completed', status === 'succeeded' ? 'info' : 'high',
      { taskId: task.taskId, type: task.type, status })
  }

  getStatus(): ManagementAgentStatus { return structuredClone(this.status) }
}

function endpointAudit(from: AgentRegistrationState, to: AgentRegistrationState, result: string,
    migration?: NonNullable<ManagedManagementPolicy['migration']>): Record<string, unknown> {
  return { tenantId: from.tenantId, deviceId: from.deviceId, oldOrigin: from.managementUrl,
    newOrigin: migration?.toOrigin ?? to.managementUrl,
    trustAnchorDigest: migration?.trustAnchorSha256 ?? to.serverTrustAnchorSha256,
    generation: to.managementEndpointGeneration ?? from.managementEndpointGeneration ?? 0,
    rollbackUntil: migration?.rollbackUntil ?? to.managementRollbackUntil ?? null, result }
}

let runtime: ManagementAgentRuntime | null = null

export function startManagedAgentRuntime(options: Omit<ManagementAgentRuntimeOptions, 'storageRoot' | 'bootstrapPaths'>): void {
  if (runtime) return
  const root = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'agent')
  const bootstrapPaths = [
    join(root, 'enrollment-bootstrap.json'),
    join(runtimeResourcesPath(), 'management', 'enrollment-bootstrap.json'),
  ]
  const enrollment = new AgentEnrollment(root)
  if (!enrollment.loadRegistration() && !bootstrapPaths.some((path) => existsSync(path))) return
  runtime = new ManagementAgentRuntime({ ...options, storageRoot: root, bootstrapPaths, enrollment })
  runtime.start()
}

export function stopManagedAgentRuntime(): void { runtime?.stop(); runtime = null }

export function getManagedAgentStatus(): ManagementAgentStatus {
  return runtime?.getStatus() || { enabled: false, running: false, lastAttemptAt: null, lastSuccessAt: null,
    lastError: null, lastGeneration: null }
}

export function getManagedAgentRegistration(): AgentRegistrationState | null {
  if (runtime) return runtime.getRegistration()
  const root = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'agent')
  return new AgentEnrollment(root).loadRegistration()
}

export async function redeemManagedUninstallAuthorization(code: string): Promise<unknown> {
  if (!runtime) throw new Error('MANAGEMENT_AGENT_UNAVAILABLE')
  return runtime.redeemUninstallAuthorization(code)
}

export async function executeBoundedManagementTask(task: RemoteTaskEnvelope,
    dispatch: (method: string, params?: Record<string, unknown>) => Promise<any>): Promise<Record<string, unknown>> {
  switch (task.type) {
    case 'policy_refresh': return await dispatch('policy.refresh')
    case 'quick_scan': return await dispatch('malware.scan.start', { type: 'quick' })
    case 'full_scan': return await dispatch('malware.scan.start', { type: 'full' })
    case 'signature_update': return await dispatch('malware.signatures.update')
    case 'diagnostics': return await dispatch('health')
    default: throw new Error('MANAGEMENT_TASK_NOT_IMPLEMENTED')
  }
}
