import { createServer, type Server, type Socket } from 'node:net'
import { createHash, randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, rmSync, writeFileSync, writeSync } from 'node:fs'
import { unlink } from 'node:fs/promises'
import { execFile, spawnSync } from 'node:child_process'
import { availableParallelism, hostname } from 'node:os'
import { IndependentTaskPool } from './independent_task_pool'
import { BROKER_PIPE_PATH, BROKER_PROTOCOL_VERSION, type BrokerRequest, type BrokerResponse } from './broker_protocol'
import {
  authorizeAndDispatch, BrokerAuthorizer, loadBrokerAuthToken, loadMaintenanceHostAuthToken,
} from './broker_authorization'
import { getAddon, isAddonLoaded } from './native_loader'
import { applyPolicyToKernel, getPersistedPolicy, initializePolicyStore, normalizePolicy, persistPolicy, preparePolicyUpdate } from './policy_store'
import { getTrustedUnlockInfo, trustedUnlock } from './trusted_unlock'
import { adjudicateFile, invalidateFileVerdicts } from './file_content_adjudicator'
import { processOutboundReady, pruneDeliveredTransactions, recoverOutboundTransactions } from './outbound_delivery'
import { isPackagedRuntime, quitRuntime, runtimeExecutablePath, runtimeResourcesPath } from './runtime'
import { resolveFileIdentity, resolveProcessIdentity, resolveProcessIdentityForProcessKey } from './process_identity'
import { EdrRuntime } from './edr_runtime'
import { EdrEventStore } from './edr_event_store'
import { EdrIngestion } from './edr_ingestion'
import { EdrLocalSensors, type EdrLocalSensorSnapshot } from './edr_local_sensors'
import { EdrLocalSensorProcess } from './edr_local_sensor_process'
import { EdrSignedBaselineStore } from './edr_signed_baseline'
import { EdrResponseStore } from './edr_response_store'
import { EdrResponseCoordinator } from './edr_response_coordinator'
import { EdrResponseAdapter } from './edr_response_adapter'
import { EdrRecoveryExecutor } from './edr_recovery'
import type { EdrFinding, EdrObservation, EdrQueueStats, EdrResponseRecord, EdrTransportEvent } from './edr_types'
import { createAgentHandlers } from './agent_view'
import { CompositeMalwareEngine } from './malware_engine'
import { DefenderMalwareEngine, NativeAmsiMalwareEngine, createOemMalwareEngine } from './malware_native_adapter'
import { CommunityRuleStore, type ActiveCommunityRulePack, type CommunityRuleKind } from './community_rule_store'
import { parseCommunityRuleActivationRequest } from './community_rule_activation'
import { YaraXProcessMalwareEngine } from './yara_x_adapter'
import { ClamAvProcessMalwareEngine } from './clamav_process_adapter'
import { loadLocalMalwareRuntime } from './local_malware_runtime'
import { importSigmaRulePack, type ImportedSigmaRule } from './sigma_rule_importer'
import { importCommunityReputationPack, overlayCommunityReputation } from './community_reputation_importer'
import { MalwareScanStore } from './malware_scan_store'
import { MalwareScanFindingStore } from './malware_scan_finding_store'
import { MalwareScanCoordinator, createMalwareScanView } from './malware_scan_coordinator'
import { MalwareQuarantine } from './malware_quarantine'
import { MalwareClassificationCache } from './malware_classification_cache'
import { UsnJournalReader } from './usn_journal'
import type { MalwareScanResult, MalwareScanType } from './malware_types'
import { NetworkRateSampler, readComputerInformation } from './computer_information'
import { DiskCleanupService } from './disk_cleanup'
import {
  executeBoundedManagementTask, getManagedAgentRegistration, getManagedAgentStatus,
  redeemManagedUninstallAuthorization, startManagedAgentRuntime, stopManagedAgentRuntime,
} from './management_agent_runtime'
import {
  loadTrustedOfflineUninstallKeys, redeemOnlineWithPreflight, UninstallAuthorizationVerifier,
  type TrustedUninstallKey,
} from './uninstall_authorization'
import { UninstallReplayStore } from './uninstall_replay_store'
import { loadTrustedUpgradeKeys, UpgradeAuthorizationVerifier } from './upgrade_authorization'
import type { ManagedPolicyRuntimeProjection } from './managed_policy_runtime'
import { clearImSessionHealth, imSessionHealthReady, getImTextBrokerStatus, handleImTextBrokerRequest } from './im_text_broker'
import { ImSessionSupervisor, ImSessionSupervisorFleet, type ImAgentProcess, type ImSessionAuth } from './im_session_supervisor'
import { startEndpointControls, stopEndpointControls } from './endpoint_controls'
import { recordExternalEndpointEvent } from './dlp_events'
import {
  getPolicySourceStatus,
  refreshPolicySource,
  restoreCachedPolicyFromSource,
  startPolicySource,
  stopPolicySource,
} from './policy_source'

let brokerServer: Server | null = null
let brokerAuthorizer = new BrokerAuthorizer(null)
const imSessionAuth: ImSessionAuth[] = []
const imBootstrapPaths = new Map<number, string>()
let imSessionSupervisor: ImSessionSupervisorFleet | null = null
let imSessionSupervisorTimer: NodeJS.Timeout | null = null
let uninstallAuthorizationVerifier: UninstallAuthorizationVerifier | null = null
let upgradeAuthorizationVerifier: UpgradeAuthorizationVerifier | null = null
let startedAt = 0
const BROKER_RUNTIME_INITIALIZATION_DELAY_MS = 5_000
const MANAGED_STORAGE_ACL_TIMEOUT_MS = 10_000
let brokerRuntimeInitializationTimer: NodeJS.Timeout | null = null
let brokerRuntimeInitializationState: 'stopped' | 'initializing' | 'ready' | 'degraded' = 'stopped'
let eventPumpActive = false
let eventPumpPromise: Promise<void> | null = null
let deliveryQueue: Promise<void> = Promise.resolve()
const MAX_REALTIME_SCANS = Math.max(4, Math.min(8, availableParallelism()))
const realtimeScanPool = new IndependentTaskPool(MAX_REALTIME_SCANS,
  (fileName, waitMs, active, concurrency) => addonDebugLog('fileaudit',
    `scan dequeued waitMs=${waitMs} active=${active}/${concurrency} path=${fileName}`))
let localSystemIdentity: boolean | null = null
let recoveryStarted = false
let edrRuntime: EdrRuntime | null = null
let edrIngestion: EdrIngestion | null = null
let edrLocalSensors: EdrLocalSensors | null = null
let edrSignedBaseline: EdrSignedBaselineStore | null = null
let edrResponseAdapter: EdrResponseAdapter | null = null
let edrResponseStore: EdrResponseStore | null = null
let edrRecoveryExecutor: EdrRecoveryExecutor | null = null
let communityReputationExpiryTimer: NodeJS.Timeout | null = null
let malwareSignatureUpdateTimer: NodeJS.Timeout | null = null
let edrResponseQueue: Promise<void> = Promise.resolve()
let edrResponseGeneration = Date.now()
let malwareEngine: CompositeMalwareEngine | null = null
let malwareScanCoordinator: MalwareScanCoordinator | null = null
let malwareFindingStore: MalwareScanFindingStore | null = null
let malwareQuarantine: MalwareQuarantine | null = null
let malwareClassificationCache: MalwareClassificationCache | null = null
let diskCleanupService: DiskCleanupService | null = null
const diskCleanupOperations = new Map<string, AbortController>()
const brokerFileEvents: any[] = []
const brokerNetEvents: any[] = []
const brokerEdrResponseEvents: any[] = []
const MAX_BROKER_EVENTS = 512
const FILE_EVENT_SIZE = 3648
const NET_EVENT_SIZE = 5624
const eventTypes = [
  'unknown', 'file_create', 'file_write', 'file_read', 'file_delete', 'file_rename',
  'network_connect', 'network_disconnect', 'http_request', 'http_response',
  'ftp_command', 'registry_change', 'sni_capture', 'file_outbound_ready',
  'file_inbound_ready',
]
const actions = ['allowed', 'blocked', 'logged', 'quarantined']
const directions = ['unknown', 'local', 'inbound', 'outbound']
const channels = ['unknown', 'local', 'vmware', 'network_share', 'removable', 'im', 'cloud_drive']
const agentHandlers = createAgentHandlers({
  readAddonLoaded: () => isAddonLoaded(),
  readConnection: () => isAddonLoaded() ? getAddon()?.dlp?.kernel_comm?.getConnectionState?.() || null : null,
  readProtection: () => isAddonLoaded() ? getAddon()?.dlp?.kernel_comm?.getProtectionState?.() || null : null,
  readPolicySourceStatus: () => {
    const managed = getManagedAgentStatus()
    return managed.enabled ? managed : getPolicySourceStatus()
  },
  readEdrStatus: () => edrRuntime?.getStatus() || null,
  readFindings: (limit) => edrRuntime?.getFindings(limit) || [],
  readDeviceName: () => hostname(),
  readVersion: () => process.env.npm_package_version || '1.0.0.14',
})
const computerNetworkSampler = new NetworkRateSampler()

function requireDiskCleanupService(): DiskCleanupService {
  if (diskCleanupService) return diskCleanupService
  const addon = getAddon()
  if (!addon?.disk_cleanup?.resolveActiveUserRoots) throw new Error('CLEANUP_ACTIVE_USER_ROOTS_UNAVAILABLE')
  diskCleanupService = new DiskCleanupService({
    resolveRoots: async () => addon.disk_cleanup!.resolveActiveUserRoots(),
    auditPath: join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'log', 'cleanup-audit.jsonl'),
  })
  return diskCleanupService
}

function enumValue(values: string[], value: number, fallback = 'unknown'): string {
  return values[value] || fallback
}

function requireUninstallAuthorizationVerifier(): UninstallAuthorizationVerifier {
  if (uninstallAuthorizationVerifier) return uninstallAuthorizationVerifier
  const registration = getManagedAgentRegistration()
  if (!registration) throw new Error('UNINSTALL_AGENT_NOT_ENROLLED')
  const offlineKeyPath = join(runtimeResourcesPath(), 'maintenance', 'offline-uninstall-public-keys.json')
  const offlineKeys = existsSync(offlineKeyPath) ? loadTrustedOfflineUninstallKeys(offlineKeyPath) : []
  uninstallAuthorizationVerifier = new UninstallAuthorizationVerifier({
    identity: {
      tenantId: registration.tenantId,
      deviceId: registration.deviceId,
      installationId: registration.installId,
    },
    onlineKeys: registration.signingKeys.filter((key) => key.usage === 'uninstall') as TrustedUninstallKey[],
    offlineKeys,
    replayStore: new UninstallReplayStore(),
  })
  return uninstallAuthorizationVerifier
}

function requireUpgradeAuthorizationVerifier(): UpgradeAuthorizationVerifier {
  if (upgradeAuthorizationVerifier) return upgradeAuthorizationVerifier
  const registration = getManagedAgentRegistration()
  if (!registration) throw new Error('UPGRADE_AGENT_NOT_ENROLLED')
  const keyPath = join(runtimeResourcesPath(), 'maintenance', 'upgrade-public-keys.json')
  if (!existsSync(keyPath)) throw new Error('UPGRADE_TRUST_KEY_REQUIRED')
  upgradeAuthorizationVerifier = new UpgradeAuthorizationVerifier({
    installationId: registration.installId,
    currentVersion: process.env.npm_package_version || '1.0.0-5',
    keys: loadTrustedUpgradeKeys(keyPath),
  })
  return upgradeAuthorizationVerifier
}

function utf16Field(buffer: Buffer, offset: number, capacity: number, length: number): string {
  const characters = Math.min(length, capacity)
  return buffer.subarray(offset, offset + characters * 2).toString('utf16le').split('\0', 1)[0]
}

function asciiField(buffer: Buffer, offset: number, capacity: number, length: number): string {
  return buffer.subarray(offset, offset + Math.min(length, capacity)).toString('utf8').split('\0', 1)[0]
}

function normalizeRawPath(value: string): string {
  const lower = value.toLowerCase()
  if (lower.startsWith('\\??\\unc\\') || lower.startsWith('\\\\?\\unc\\')) {
    return `\\\\${value.slice(8)}`
  }
  if (lower.startsWith('\\??\\') || lower.startsWith('\\\\?\\')) return value.slice(4)
  if (lower.startsWith('\\systemroot\\')) {
    return join(process.env.SystemRoot || 'C:\\Windows', value.slice(12))
  }
  return value
}

function scanPathForRawPath(value: string): string {
  if (value.toLowerCase().startsWith('\\device\\')) {
    return `\\\\?\\GLOBALROOT${value}`
  }
  return normalizeRawPath(value)
}

function parseRawFileEvent(value: unknown): any | null {
  if (!Buffer.isBuffer(value) || value.length !== FILE_EVENT_SIZE) return null
  const rawFileName = utf16Field(value, 544, 512, value.readUInt16LE(542))
  const rawOriginalFileName = utf16Field(value, 1570, 512, value.readUInt16LE(1568))
  const rawQuarantineFileName = utf16Field(value, 2596, 512, value.readUInt16LE(2594))
  const timestamp = value.readBigInt64LE(8)
  return {
    hasEvent: true,
    type: enumValue(eventTypes, value.readUInt32LE(0)),
    processId: value.readUInt32LE(16),
    processName: utf16Field(value, 22, 260, value.readUInt16LE(20)),
    fileName: normalizeRawPath(rawFileName),
    originalFileName: normalizeRawPath(rawOriginalFileName),
    quarantineFileName: normalizeRawPath(rawQuarantineFileName),
    rawFileName,
    rawOriginalFileName,
    rawQuarantineFileName,
    fileSize: value.readUInt32LE(3620),
    fileSizeHigh: value.readUInt32LE(3624),
    lastWriteTimeLow: value.readUInt32LE(3628),
    lastWriteTimeHigh: value.readUInt32LE(3632),
    action: enumValue(actions, value.readUInt32LE(3636), 'logged'),
    direction: enumValue(directions, value.readUInt32LE(3640)),
    channel: enumValue(channels, value.readUInt32LE(3644)),
    timestamp: Number(timestamp),
    timestampMs: timestamp > 116444736000000000n
      ? Number((timestamp - 116444736000000000n) / 10000n)
      : 0,
  }
}

function parseRawNetEvent(value: unknown): any | null {
  if (!Buffer.isBuffer(value) || value.length !== NET_EVENT_SIZE) return null
  const timestamp = value.readBigInt64LE(8)
  const bodyLength = Math.min(value.readUInt16LE(3554), 2048)
  return {
    hasEvent: true,
    type: enumValue(eventTypes, value.readUInt32LE(0)),
    processId: value.readUInt32LE(16),
    processName: utf16Field(value, 22, 256, value.readUInt16LE(20)),
    remoteAddress: asciiField(value, 536, 128, value.readUInt16LE(534)),
    localAddress: asciiField(value, 666, 128, value.readUInt16LE(664)),
    url: utf16Field(value, 796, 1024, value.readUInt16LE(794)),
    sniDomain: utf16Field(value, 2846, 256, value.readUInt16LE(2844)),
    contentType: utf16Field(value, 3360, 64, value.readUInt16LE(3358)),
    contentEncoding: utf16Field(value, 3490, 32, value.readUInt16LE(3488)),
    bodyPreview: Buffer.from(value.subarray(3556, 3556 + bodyLength)),
    protocol: value.readUInt8(5604),
    remotePort: value.readUInt16LE(5606),
    localPort: value.readUInt16LE(5608),
    action: enumValue(actions, value.readUInt32LE(5612), 'logged'),
    timestamp: Number(timestamp),
    timestampMs: timestamp > 116444736000000000n
      ? Number((timestamp - 116444736000000000n) / 10000n)
      : 0,
  }
}

function isRunningAsLocalSystem(): boolean {
  if (localSystemIdentity !== null) return localSystemIdentity
  const whoami = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe')
  const result = spawnSync(whoami, ['/user', '/fo', 'csv', '/nh'], {
    windowsHide: true,
    encoding: 'utf8',
  })
  localSystemIdentity = result.status === 0 && /"S-1-5-18"/i.test(result.stdout || '')
  return localSystemIdentity
}

function enqueueRealtimeScan(fileName: string, task: () => Promise<void>): void {
  void realtimeScanPool.enqueue(fileName, task).catch((error: any) => {
    console.warn(`[fileaudit] file adjudication failed path=${fileName}:`, error)
    addonDebugLog('fileaudit', `scan failed path=${fileName} error=${error?.message || String(error)}`)
  })
}

export function isSystemBrokerMode(): boolean {
  return process.env.PS_SYSTEM_BROKER === '1' ||
    process.argv.some((argument) => argument === '--ps-broker' || argument.startsWith('--ps-broker='))
}

function driverPath(): string | undefined {
  return isPackagedRuntime() ? join(runtimeResourcesPath(), 'driver', 'PersonalSafer.sys') : undefined
}

function requireKernel(): { addon: any; kernel: any } {
  const addon = getAddon()
  if (!addon || !isAddonLoaded()) throw new Error('NATIVE_ADDON_UNAVAILABLE')
  const kernel = addon.dlp?.kernel_comm
  if (!kernel?.connect?.()) throw new Error('DRIVER_DEVICE_UNAVAILABLE')
  const connection = kernel.getConnectionState?.()
  if (connection?.canControl !== true) throw new Error('BROKER_CONTROL_HANDLE_UNAVAILABLE')
  return { addon, kernel }
}

function runManagedStorageAcl(icacls: string, args: string[], operation: string): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(icacls, args, {
      windowsHide: true,
      encoding: 'utf8',
      timeout: MANAGED_STORAGE_ACL_TIMEOUT_MS,
      maxBuffer: 256 * 1024,
    }, (error, stdout, stderr) => {
      if (error) {
        reject(new Error(`${operation}:${error.code || error.message}:${stderr || stdout}`))
        return
      }
      resolve()
    })
  })
}

async function initializeCoreStorage(quarantineRoot: string): Promise<void> {
  const dataRoot = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer')
  const directories = [
    join(dataRoot, 'config'),
    join(quarantineRoot, 'OutboundStaging'),
    join(quarantineRoot, 'Blocked'),
    join(dataRoot, 'OutboundTransactions'),
  ]
  for (const directory of directories) mkdirSync(directory, { recursive: true })
  if (!isRunningAsLocalSystem()) throw new Error('MANAGED_STORAGE_REQUIRES_LOCAL_SYSTEM')
  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  for (const directory of directories) {
    await runManagedStorageAcl(icacls, [
      directory,
      '/inheritance:r',
      '/grant:r',
      '*S-1-5-18:(OI)(CI)F',
      '*S-1-5-32-544:(OI)(CI)F',
      '/C', '/Q',
    ], `CORE_STORAGE_ACL_FAILED:${directory}`)
  }
}

async function initializeManagedStorage(quarantineRoot: string): Promise<string> {
  const dataRoot = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer')
  const eventsRoot = join(dataRoot, 'edr', 'events-v2')
  const managedDirectories = [
    join(dataRoot, 'edr'),
    eventsRoot,
  ]
  for (const directory of managedDirectories) mkdirSync(directory, { recursive: true })
  if (!isRunningAsLocalSystem()) throw new Error('MANAGED_STORAGE_REQUIRES_LOCAL_SYSTEM')

  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  const applyAcls = async () => {
    for (const directory of managedDirectories) {
      await runManagedStorageAcl(icacls, [
        directory,
        '/inheritance:r',
        '/grant:r',
        '*S-1-5-18:(OI)(CI)F',
        '*S-1-5-32-544:(OI)(CI)F',
        '/C', '/Q',
      ], `MANAGED_STORAGE_ACL_FAILED:${directory}`)
    }
  }

  await applyAcls()
  try {
    probeManagedStorage(eventsRoot)
    return eventsRoot
  } catch (error: any) {
    if (!['EPERM', 'EACCES'].includes(error?.code || '')) {
      throw new Error(`MANAGED_STORAGE_WRITE_PROBE_FAILED:${error?.code || error?.message || String(error)}`)
    }
  }

  await runManagedStorageAcl(
    icacls, [eventsRoot, '/reset', '/C', '/Q'], `MANAGED_STORAGE_ACL_RESET_FAILED:${eventsRoot}`)
  await applyAcls()
  try {
    probeManagedStorage(eventsRoot)
    return eventsRoot
  } catch (error: any) {
    throw new Error(`MANAGED_STORAGE_WRITE_PROBE_FAILED:${error?.code || error?.message || String(error)}`)
  }
}

function probeManagedStorage(eventsRoot: string): void {
  mkdirSync(eventsRoot, { recursive: true })
  const probePath = join(eventsRoot, `.write-probe-${process.pid}-${Date.now()}`)
  let descriptor: number | null = null
  try {
    try {
      descriptor = openSync(probePath, 'wx')
    } catch (error: any) {
      throw managedStorageProbeError('CREATE', error)
    }
    try {
      writeSync(descriptor, 'probe', undefined, 'utf8')
    } catch (error: any) {
      throw managedStorageProbeError('WRITE', error)
    }
  } finally {
    if (descriptor !== null) closeSync(descriptor)
  }
  try {
    rmSync(probePath, { force: true })
  } catch (error: any) {
    throw managedStorageProbeError('DELETE', error)
  }
}

function managedStorageProbeError(stage: 'CREATE' | 'WRITE' | 'DELETE', cause: any): Error {
  const error = new Error(
    `MANAGED_STORAGE_PROBE_${stage}_FAILED:${cause?.code || cause?.message || String(cause)}`,
    { cause },
  )
  ;(error as NodeJS.ErrnoException).code = cause?.code
  return error
}

function brokerQuarantineRoot(): string {
  return join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'Quarantine')
}

function brokerEdrStorageRoot(): string {
  return process.env.PS_EDR_STORAGE_ROOT || (isPackagedRuntime()
    ? join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'edr')
    : join(process.cwd(), '.personalsafer-dev', 'edr'))
}

function communityRuleStorageRoot(): string {
  return join(brokerEdrStorageRoot(), 'community-rules')
}

function scheduleCommunityReputationExpiry(expiresAtMs: number): void {
  if (communityReputationExpiryTimer) clearTimeout(communityReputationExpiryTimer)
  const delay = Math.min(Math.max(expiresAtMs - Date.now() + 100, 100), 0x7fffffff)
  communityReputationExpiryTimer = setTimeout(() => {
    communityReputationExpiryTimer = null
    try {
      const addon = getAddon()
      if (!addon || !isAddonLoaded()) return
      const result = applyPolicyToKernel(addon, withCommunityReputation(getPersistedPolicy()), edrRuntime?.getPolicy())
      if (!result.success) throw new Error(result.error || 'COMMUNITY_REPUTATION_EXPIRY_APPLY_FAILED')
    } catch (error: any) {
      console.warn('[broker] community reputation expiry refresh failed:', error?.message || error)
    }
  }, delay)
  communityReputationExpiryTimer.unref?.()
}

function withCommunityReputation(policy: any): any {
  try {
    const active = new CommunityRuleStore(communityRuleStorageRoot()).getActive('reputation')
    const reputation = importCommunityReputationPack(JSON.parse(readFileSync(active.entrypoint, 'utf8')))
    if (reputation.active) scheduleCommunityReputationExpiry(reputation.expiresAtMs)
    return overlayCommunityReputation(policy, reputation)
  } catch (error: any) {
    if (error?.code !== 'ENOENT') console.warn('[broker] community reputation unavailable:', error?.message || error)
    return policy
  }
}

const COMMUNITY_RULE_KINDS: CommunityRuleKind[] = ['yara-x', 'sigma', 'reputation']

function communityRuleSummary(pack: ActiveCommunityRulePack): object {
  return {
    kind: pack.kind,
    active: true,
    version: pack.version,
    issuedAtMs: pack.issuedAtMs,
    license: structuredClone(pack.license),
    fileCount: pack.files.length,
  }
}

function getCommunityRuleStatus(): object[] {
  const store = new CommunityRuleStore(communityRuleStorageRoot())
  return COMMUNITY_RULE_KINDS.map((kind) => {
    try {
      return communityRuleSummary(store.getActive(kind))
    } catch (error: any) {
      if (error?.code !== 'ENOENT') console.warn(`[broker] ${kind} rule status unavailable:`, error?.message || error)
      return { kind, active: false }
    }
  })
}

async function restartMalwareProtection(): Promise<void> {
  const coordinator = malwareScanCoordinator
  const engine = malwareEngine
  malwareScanCoordinator = null
  malwareFindingStore = null
  malwareEngine = null
  malwareQuarantine = null
  malwareClassificationCache = null
  if (coordinator) await coordinator.shutdown()
  else if (engine) await engine.shutdown()
  startMalwareProtection(brokerEdrStorageRoot())
}

async function activateCommunityRules(params: unknown): Promise<object> {
  const input = parseCommunityRuleActivationRequest(params)
  const kind = input.kind
  let sigmaRules: ImportedSigmaRule[] | null = null
  const store = new CommunityRuleStore(communityRuleStorageRoot())
  const active = store.activate(join(communityRuleStorageRoot(), 'incoming', input.stageName), (candidate) => {
    if (candidate.kind !== kind) throw new Error('COMMUNITY_RULE_KIND_MISMATCH')
    if (kind === 'sigma') sigmaRules = importSigmaRulePack(JSON.parse(readFileSync(candidate.entrypoint, 'utf8')))
    if (kind === 'reputation') importCommunityReputationPack(JSON.parse(readFileSync(candidate.entrypoint, 'utf8')))
  })
  if (kind === 'sigma') requireEdrRuntime().setSigmaRules(sigmaRules || [])
  if (kind === 'yara-x') await restartMalwareProtection()
  if (kind === 'reputation') {
    const { addon } = requireKernel()
    const result = applyPolicyToKernel(addon, withCommunityReputation(getPersistedPolicy()), edrRuntime?.getPolicy())
    if (!result.success) throw new Error(result.error || 'COMMUNITY_REPUTATION_APPLY_FAILED')
  }
  return communityRuleSummary(active)
}

async function loadAndRestore(storageInitialized = false, edrPolicy?: any): Promise<any> {
  const addon = getAddon()
  if (!addon || !isAddonLoaded()) throw new Error('NATIVE_ADDON_UNAVAILABLE')
  const quarantineRoot = brokerQuarantineRoot()
  if (!storageInitialized) await initializeCoreStorage(quarantineRoot)
  const loadResult = addon.dlp.driver_loader.load(driverPath())
  if (!loadResult?.success) throw new Error(loadResult?.error || 'DRIVER_LOAD_FAILED')
  const { kernel } = requireKernel()
  if (!kernel.initializeProtection?.()) throw new Error('PROTECTION_INITIALIZATION_FAILED')
  if (!kernel.setQuarantineConfig?.({
    enabled: true,
    rootDirectory: `\\??\\${quarantineRoot}`,
  })) throw new Error('QUARANTINE_INITIALIZATION_FAILED')
  const policyResult = applyPolicyToKernel(addon, withCommunityReputation(getPersistedPolicy()), edrPolicy || edrRuntime?.getPolicy())
  if (!policyResult.success) throw new Error(policyResult.error || 'POLICY_RESTORE_FAILED')
  startBrokerEventPump(kernel)
  scheduleRecovery(addon)
  return { ...loadResult, policy: getPersistedPolicy() }
}

function appendBounded(target: any[], values: any[]): void {
  target.push(...values)
  if (target.length > MAX_BROKER_EVENTS) target.splice(0, target.length - MAX_BROKER_EVENTS)
}

function logEdrFindings(findings: any[]): void {
  for (const finding of findings) {
    console.warn(`[edr] finding rule=${finding.ruleId} severity=${finding.severity} process=${finding.processName} target=${finding.target}`)
    addonDebugLog('edr', `finding rule=${finding.ruleId} severity=${finding.severity} process=${finding.processName} target=${finding.target}`)
  }
  if (findings.length && edrResponseAdapter) {
    edrResponseQueue = edrResponseQueue.then(async () => {
      await edrResponseAdapter?.handleFindings(findings as EdrFinding[])
    }).catch((error: any) => {
      addonDebugLog('edr', `response scheduling failed error=${error?.message || String(error)}`)
    })
  }
}

function recordBrokerFileEvents(values: any[]): void {
  appendBounded(brokerFileEvents, values)
  if (!edrRuntime) return
  for (const value of values) logEdrFindings(edrRuntime.ingestFileEvent(value))
}

function recordBrokerNetEvents(values: any[]): void {
  appendBounded(brokerNetEvents, values)
  if (!edrRuntime) return
  for (const value of values) logEdrFindings(edrRuntime.ingestNetEvent(value))
}

function publishEdrTransportHealth(stats: EdrQueueStats | null | undefined): void {
  if (!edrRuntime || !edrIngestion) return
  const health = edrIngestion.health(stats)
  edrRuntime.setCapability(
    'event_transport',
    health.state,
    `${health.details}; metrics=${JSON.stringify(health.metrics)}`,
  )
}

function drainEdrTransport(): void {
  if (!edrRuntime || !edrIngestion) return
  const reader = getAddon()?.edr?.event_reader
  if (!reader?.readEventBatch || !reader?.getQueueStats) {
    publishEdrTransportHealth(null)
    return
  }

  try {
    const stats = reader.getQueueStats() as EdrQueueStats
    for (let batchIndex = 0; batchIndex < 8; ++batchIndex) {
      const batch = reader.readEventBatch()
      if (!batch?.available) {
        edrRuntime.setCapability(
          'event_transport',
          'degraded',
          `EDR V2 event read unavailable (${Number(batch?.errorCode) || 0})`,
        )
        return
      }
      const events = Array.isArray(batch.events) ? batch.events as EdrTransportEvent[] : []
      if (events.length === 0) break
      for (const event of events) {
        const accepted = edrIngestion.accept(event)
        if (accepted.accepted) logEdrFindings(edrRuntime.ingestTransportEvent(event))
      }
    }
    publishEdrTransportHealth(stats)
  } catch (error: any) {
    const message = error?.message || String(error)
    if (message.includes('EDR_EVENT_BATCH_INVALID') || message.includes('EDR_EVENT_RECORD_INVALID')) {
      edrIngestion.markMalformed()
    }
    edrRuntime.setCapability(
      'event_transport',
      'degraded',
      `EDR V2 event drain failed: ${message}`,
    )
  }
}

function scheduleRecovery(addon: any): void {
  if (recoveryStarted) return
  recoveryStarted = true
  deliveryQueue = deliveryQueue.then(async () => {
    const recovered = await recoverOutboundTransactions(addon)
    recordBrokerFileEvents(recovered.map((item) => item.auditEvent))
    await pruneDeliveredTransactions()
  }).catch((error) => console.warn('[broker] outbound recovery failed:', error))
}

async function removeBlockedInboundFile(path: string): Promise<void> {
  let lastError: unknown
  for (const delayMs of [0, 150, 500, 1_000]) {
    if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs))
    try {
      await unlink(path)
      console.warn(`[fileaudit] blocked inbound file removed path=${path}`)
      addonDebugLog('fileaudit', `blocked inbound file removed path=${path}`)
      return
    } catch (error: any) {
      if (error?.code === 'ENOENT') return
      lastError = error
    }
  }
  const message = lastError instanceof Error ? lastError.message : String(lastError)
  console.error(`[fileaudit] blocked inbound file removal failed path=${path} error=${message}`)
  addonDebugLog('fileaudit', `blocked inbound file removal failed path=${path} error=${message}`)
}

function addonDebugLog(moduleName: string, message: string): void {
  try {
    getAddon()?.debugLog?.(moduleName, message)
  } catch {}
}

function isProductManagedPath(path: string): boolean {
  const normalized = path.replaceAll('/', '\\').toLowerCase()
  const installRoot = join(process.env.ProgramFiles || 'C:\\Program Files', 'PersonalSafer').toLowerCase()
  const dataRoot = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer').toLowerCase()
  return normalized === installRoot || normalized.startsWith(`${installRoot}\\`) ||
    normalized === dataRoot || normalized.startsWith(`${dataRoot}\\`)
}

async function scanRealtimeMalware(scanPath: string, event: any): Promise<MalwareScanResult | null> {
  const policy = getPersistedPolicy()
  const protection = policy.malwareProtection
  if (!protection?.enabled || !protection.realTime?.enabled || !malwareEngine || !malwareClassificationCache ||
      isProductManagedPath(scanPath) || !existsSync(scanPath)) return null
  if (event?.type === 'file_write') await new Promise((resolve) => setTimeout(resolve, 500))
  const health = malwareEngine.health()
  const cached = malwareClassificationCache.get(scanPath, policy.policyGeneration, health.signaturesVersion)
  if (cached) return cached
  const result = await malwareEngine.scanFile(scanPath, {
    timeoutMs: protection.realTime.timeoutMs,
    source: 'realtime',
  })
  malwareClassificationCache.set(scanPath, policy.policyGeneration, health.signaturesVersion, result,
    result.verdict === 'clean' ? 86400 : 3600)
  if (result.verdict === 'malicious') {
    try { malwareQuarantine?.quarantine(scanPath, { threatName: result.threatName, engine: result.engine, scanTaskId: 'realtime' }) }
    catch (error: any) { addonDebugLog('malware', `quarantine failed path=${scanPath} error=${error?.message || String(error)}`) }
    logEdrFindings(edrRuntime?.ingestFileEvent({
      type: 'content_scan', action: 'quarantine', fileName: scanPath,
      processId: Number(event?.processId || event?.pid) || 0, processName: event?.processName || 'unknown',
      timestampMs: Date.now(), details: { threatName: result.threatName, engine: result.engine, malwareVerdict: result.verdict },
    }) || [])
    addonDebugLog('malware', `blocked threat=${result.threatName || 'unknown'} engine=${result.engine} path=${scanPath}`)
  }
  return result
}

function scheduleAdjudication(addon: any, kernel: any, event: any): void {
  if (event?.type === 'file_outbound_ready') {
    deliveryQueue = deliveryQueue.then(async () => {
      const result = await processOutboundReady(addon, event)
      recordBrokerFileEvents([result.auditEvent])
    }).catch((error) => console.warn('[broker] outbound delivery failed:', error))
    return
  }
  const inboundReady = event?.type === 'file_inbound_ready'
  const inspectableReadChannels = new Set(['vmware', 'im', 'cloud_drive'])
  const dlpInspectable = !!event?.fileName && (inboundReady ? event.channel === 'vmware' :
    event.type === 'file_read' && inspectableReadChannels.has(event.channel))
  const malwareInspectable = !!event?.fileName && ['file_create', 'file_write', 'file_inbound_ready'].includes(event.type)
  if (!dlpInspectable && !malwareInspectable) return
  const scanPath = scanPathForRawPath(event.rawFileName || event.fileName)
  const scanTimestampMs = Number(event.timestampMs) > 0
    ? Number(event.timestampMs)
    : (Date.parse(String(event.timestamp || '')) || Date.now())
  const scanProcessId = Number(event.processId || event.pid) || 0
  const scanProcessKey = edrRuntime?.resolveProcessKey(scanProcessId, scanTimestampMs) || undefined
  enqueueRealtimeScan(scanPath, async () => {
    const malwareResult = await scanRealtimeMalware(scanPath, event)
    if (malwareResult?.verdict === 'malicious') {
      const verdict = {
        fileName: event.rawFileName || event.fileName,
        policyGeneration: getPersistedPolicy().policyGeneration,
        action: 'quarantine', ttlSeconds: 3600,
        reason: `malware:${malwareResult.threatName || malwareResult.engine}`,
        fileSize: Number(event.fileSize) >>> 0, fileSizeHigh: Number(event.fileSizeHigh) >>> 0,
        lastWriteTimeLow: Number(event.lastWriteTimeLow) >>> 0, lastWriteTimeHigh: Number(event.lastWriteTimeHigh) >>> 0,
      }
      recordBrokerFileEvents([{ type: 'content_scan', action: 'quarantine', fileName: scanPath,
        processId: event.processId || event.pid || 0, processName: event.processName || '', channel: event.channel || 'local',
        direction: event.direction || 'local', timestamp: new Date().toISOString(), timestampMs: scanTimestampMs,
        details: { reason: verdict.reason, threatName: malwareResult.threatName, engine: malwareResult.engine } }])
      kernel.submitFileVerdict?.(verdict)
      return
    }
    if (!dlpInspectable) return
    const processIdentity = resolveProcessIdentityForProcessKey(
      Number(event.processId || event.pid) || 0,
      event.processName || '',
      scanProcessKey,
    )
    console.log(`[fileaudit] scan request direction=${event.direction} channel=${event.channel} path=${scanPath}`)
    addonDebugLog('fileaudit', `scan request direction=${event.direction} channel=${event.channel} path=${scanPath}`)
    let verdict = await adjudicateFile(scanPath, event.channel || 'local', {
      processId: Number(event.processId || event.pid) || 0,
      processName: event.processName || '',
      direction: event.direction || 'unknown',
      identity: processIdentity,
    })
    if (!inboundReady && verdict?.evidence?.sourceIdentity) {
      const identity = verdict.evidence.sourceIdentity
      const size = (BigInt(Number(event.fileSizeHigh) >>> 0) << 32n) |
        BigInt(Number(event.fileSize) >>> 0)
      const lastWrite = (BigInt(Number(event.lastWriteTimeHigh) >>> 0) << 32n) |
        BigInt(Number(event.lastWriteTimeLow) >>> 0)
      if (BigInt(identity.size) !== size || BigInt(identity.lastWriteFileTime) !== lastWrite) {
        const failureAction = getPersistedPolicy().fileContentInspection
          ?.failureModeByChannel?.[event.channel === 'cloud_drive' ? 'cloudDrive' : event.channel] || 'block'
        verdict = {
          fileName: event.fileName,
          policyGeneration: getPersistedPolicy().policyGeneration,
          action: failureAction,
          ttlSeconds: 1,
          reason: 'SOURCE_IDENTITY_CHANGED',
        }
      }
    }
    if (verdict?.evidence) {
      recordBrokerFileEvents([{
        type: 'content_scan',
        action: verdict.action,
        fileName: verdict.fileName,
        processId: event.processId || event.pid || 0,
        processName: event.processName || '',
        processKey: scanProcessKey,
        channel: event.channel || 'local',
        direction: event.direction || (inboundReady ? 'inbound' : 'outbound'),
        timestamp: new Date().toISOString(),
        timestampMs: scanTimestampMs,
        details: {
          sha256: verdict.evidence.sha256,
          detectedType: verdict.evidence.detectedType,
          matches: verdict.evidence.matches,
          classification: verdict.evidence.classification,
          warnings: verdict.evidence.warnings,
          metrics: verdict.evidence.metrics,
          identity: verdict.processIdentity,
          reason: verdict.reason,
        },
      }])
    } else if (inboundReady && verdict) {
      recordBrokerFileEvents([{
        type: 'content_scan',
        action: verdict.action,
        fileName: event.fileName,
        processId: event.processId || event.pid || 0,
        processName: event.processName || '',
        processKey: scanProcessKey,
        channel: event.channel || 'vmware',
        direction: event.direction || 'inbound',
        timestamp: new Date().toISOString(),
        timestampMs: scanTimestampMs,
        details: { reason: verdict.reason },
      }])
    }
    const submission = verdict ? {
      ...verdict,
      fileName: event.rawFileName || event.fileName,
      fileSize: Number(event.fileSize) >>> 0,
      fileSizeHigh: Number(event.fileSizeHigh) >>> 0,
      lastWriteTimeLow: Number(event.lastWriteTimeLow) >>> 0,
      lastWriteTimeHigh: Number(event.lastWriteTimeHigh) >>> 0,
    } : null
    if (verdict) {
      console.log(`[fileaudit] scan verdict action=${verdict.action} reason=${verdict.reason} path=${scanPath}`)
      addonDebugLog('fileaudit', `scan verdict action=${verdict.action} reason=${verdict.reason} path=${scanPath}`)
      if (verdict.evidence?.detectedType?.family === 'image') {
        addonDebugLog('fileaudit',
          `ocr completed chars=${verdict.evidence.metrics?.extractedTextChars || 0} languages=${(verdict.evidence.metrics?.ocrLanguages || []).join('+')} confidence=${verdict.evidence.metrics?.ocrConfidence ?? 'unknown'} keywordMatches=${verdict.evidence.metrics?.ocrKeywordMatches || 0}/${verdict.evidence.metrics?.ocrKeywordRules || 0} warnings=${(verdict.evidence.warnings || []).join(',')} path=${scanPath}`)
      }
    }
    if (inboundReady && verdict && (verdict.action === 'block' || verdict.action === 'quarantine')) {
      await removeBlockedInboundFile(scanPath)
    } else if (submission && !kernel.submitFileVerdict?.(submission)) {
      console.warn('[fileaudit] kernel rejected file verdict:', submission.fileName)
    }
  })
}

function startBrokerEventPump(kernel: any): void {
  if (eventPumpActive) return
  eventPumpActive = true
  edrRuntime?.setCapability('file_sensor', 'active', 'MiniFilter raw event adapter connected')
  edrRuntime?.setCapability('network_sensor', 'active', 'WFP raw event adapter connected')
  console.log('[broker] raw event pump started')
  eventPumpPromise = (async () => {
    let firstDrain = true
    while (eventPumpActive) {
      try {
        kernel.sendContentHeartbeat?.(getPersistedPolicy().policyGeneration)
      } catch {}
      // The packaged SYSTEM broker must not use the native AsyncWorker wait.
      // Electron can terminate with STATUS_BREAKPOINT when that worker resolves
      // after driver startup. Bounded polling keeps the event loop responsive.
      await new Promise((resolve) => setTimeout(resolve, 250))
      if (!eventPumpActive) break
      try {
        drainEdrTransport()
        if (firstDrain) console.log('[broker] first raw file-event drain started')
        for (let i = 0; i < 64; ++i) {
          const rawEvent = kernel.readFileEventRaw?.()
          if (!rawEvent) break
          const event = parseRawFileEvent(rawEvent)
          if (!event) throw new Error('INVALID_RAW_FILE_EVENT_ABI')
          recordBrokerFileEvents([event])
          const addon = getAddon()
          scheduleAdjudication(addon, kernel, event)
        }
        if (firstDrain) console.log('[broker] first raw file-event drain completed')
        for (let i = 0; i < 32; ++i) {
          const rawEvent = kernel.readNetEventRaw?.()
          if (!rawEvent) break
          const event = parseRawNetEvent(rawEvent)
          if (!event) throw new Error('INVALID_RAW_NET_EVENT_ABI')
          recordBrokerNetEvents([event])
        }
        if (firstDrain) console.log('[broker] first raw network-event drain completed')
        firstDrain = false
      } catch (error) {
        console.warn('[broker] event drain failed:', error)
        const details = error instanceof Error ? error.message : String(error)
        edrRuntime?.setCapability('file_sensor', 'degraded', details)
        edrRuntime?.setCapability('network_sensor', 'degraded', details)
      }
    }
  })()
}

async function dispatch(request: BrokerRequest): Promise<any> {
  if (request.version !== BROKER_PROTOCOL_VERSION) throw new Error('BROKER_PROTOCOL_MISMATCH')
  if (brokerRuntimeInitializationState !== 'ready' &&
      !['agent.summary', 'agent.events', 'malware.scan.tasks', 'malware.scan.findings', 'service.shutdown',
        'im.text.bootstrap', 'im.text.policy', 'im.text.audit', 'im.text.health', 'im.text.shutdown',
        'im.text.status',
        'maintenance.uninstall.redeem', 'maintenance.uninstall.verifyOffline',
        'maintenance.uninstall.consume', 'maintenance.upgrade.verify', 'maintenance.upgrade.consume'].includes(request.method)) {
    throw new Error(brokerRuntimeInitializationState === 'degraded'
      ? 'BROKER_RUNTIME_DEGRADED'
      : 'BROKER_RUNTIME_INITIALIZING')
  }
  switch (request.method) {
    case 'endpoint.audit': {
      if (request.auth?.role !== 'im_session_agent') throw new Error('IM_SESSION_AUTH_REQUIRED')
      const value = request.params
      if (!value || Object.keys(value).sort().join(',') !== 'action,details,processId,processName,type' ||
          !['clipboard_content', 'clipboard', 'screenshot_content', 'endpoint_error'].includes(value.type) ||
          !['logged', 'blocked'].includes(value.action) || typeof value.details !== 'string' || value.details.length > 2048 ||
          typeof value.processName !== 'string' || value.processName.length > 256 ||
          !Number.isSafeInteger(value.processId) || value.processId < 0) throw new Error('ENDPOINT_AUDIT_INVALID')
      recordExternalEndpointEvent(value)
      return { accepted: true }
    }
    case 'im.text.bootstrap': {
      const result = handleImTextBrokerRequest(request, getPersistedPolicy().policyGeneration, getPersistedPolicy())
      const path = imBootstrapPaths.get(Number(request.auth?.sessionId))
      if (path) { rmSync(path, { force: true }); imBootstrapPaths.delete(Number(request.auth?.sessionId)) }
      return result
    }
    case 'im.text.policy':
    case 'im.text.health':
    case 'im.text.shutdown':
      return handleImTextBrokerRequest(request, getPersistedPolicy().policyGeneration, getPersistedPolicy())
    case 'im.text.audit': {
      const result = handleImTextBrokerRequest(request, getPersistedPolicy().policyGeneration, getPersistedPolicy())
      const event = request.params
      recordExternalEndpointEvent({ type: 'im_text_evaluation', action: 'logged', processId: event.processId,
        processName: event.adapterId, details: `stage=evaluation decision=${event.action} sha256=${event.contentSha256} generation=${event.policyGeneration} ruleCount=${event.ruleIds.length}` })
      return result
    }
    case 'im.text.status':
      return { ...getImTextBrokerStatus(), supervisor: imSessionSupervisor?.snapshot() || {
        state: 'unsupported', sessionId: 0, processId: 0, restartCount: 0, errorCode: 'IM_AGENT_NOT_STARTED',
      } }
    case 'maintenance.uninstall.redeem': {
      if (!request.params || Object.keys(request.params).some((key) => key !== 'code') ||
          typeof request.params.code !== 'string' || !/^\d{8}$/u.test(request.params.code)) {
        throw new Error('UNINSTALL_AUTHORIZATION_REQUEST_INVALID')
      }
      return redeemOnlineWithPreflight(
        requireUninstallAuthorizationVerifier(),
        () => redeemManagedUninstallAuthorization(request.params.code),
      )
    }
    case 'maintenance.uninstall.verifyOffline': {
      if (!request.params || Object.keys(request.params).some((key) => key !== 'token') ||
          typeof request.params.token !== 'string' || Buffer.byteLength(request.params.token, 'utf8') > 16_384) {
        throw new Error('UNINSTALL_AUTHORIZATION_REQUEST_INVALID')
      }
      return requireUninstallAuthorizationVerifier().verifyOffline(request.params.token)
    }
    case 'maintenance.uninstall.consume': {
      if (!request.params || Object.keys(request.params).some((key) => key !== 'pendingHandle') ||
          typeof request.params.pendingHandle !== 'string' ||
          !/^[A-Za-z0-9_-]{43}$/u.test(request.params.pendingHandle)) {
        throw new Error('UNINSTALL_AUTHORIZATION_REQUEST_INVALID')
      }
      imSessionSupervisor?.pause()
      try { return requireUninstallAuthorizationVerifier().consume(request.params.pendingHandle) }
      catch (error) { imSessionSupervisor?.resume(); throw error }
    }
    case 'maintenance.upgrade.verify': {
      return requireUpgradeAuthorizationVerifier().verify(request.params as any)
    }
    case 'maintenance.upgrade.consume': {
      const params = request.params as any
      if (!params || typeof params.pendingHandle !== 'string') throw new Error('UPGRADE_REQUEST_INVALID')
      imSessionSupervisor?.pause()
      try { return requireUpgradeAuthorizationVerifier().consume(params.pendingHandle) }
      catch (error) { imSessionSupervisor?.resume(); throw error }
    }
    case 'health': {
      const addon = getAddon()
      const connection = addon?.dlp?.kernel_comm?.getConnectionState?.() || null
      return {
        pid: process.pid,
        uptimeMs: Date.now() - startedAt,
        runningAsSystem: isRunningAsLocalSystem(),
        addonLoaded: isAddonLoaded(),
        connection,
        trustedUnlock: getTrustedUnlockInfo(),
        policySource: getPolicySourceStatus(),
        edr: edrRuntime?.getStatus() || null,
        imText: getImTextBrokerStatus(),
        imTextSupervisor: imSessionSupervisor?.snapshot() || { state: 'unsupported', errorCode: 'IM_AGENT_NOT_STARTED' },
      }
    }
    case 'agent.summary':
      return agentHandlers.summary(request.params)
    case 'agent.events':
      return agentHandlers.events(request.params)
    case 'agent.computerInfo': {
      const addon = getAddon()
      const cpu = addon?.monitor?.getCpuUsage?.()
      const network = addon?.monitor?.getNetworkInfo?.()
      const managed = getManagedAgentStatus()
      const source = managed.enabled ? managed : getPolicySourceStatus()
      return readComputerInformation({
        agentVersion: process.env.npm_package_version || '1.0.0.14',
        cpuPercent: Math.max(0, Math.min(100, Number(cpu?.totalUsage) || 0)),
        networkCounters: Array.isArray(network?.interfaces) ? network.interfaces.map((item: any) => ({
          name: String(item?.name || ''),
          received: Math.max(0, Number(item?.bytesReceived) || 0),
          sent: Math.max(0, Number(item?.bytesSent) || 0),
        })).filter((item: any) => item.name) : [],
        managementConnected: source.enabled && source.running && source.lastError === null,
        lastSyncAt: source.lastSuccessAt,
      }, computerNetworkSampler)
    }
    case 'cleanup.scan': {
      if (!request.params || Object.keys(request.params).some((key) => key !== 'ruleIds' && key !== 'operationId') ||
          typeof request.params.operationId !== 'string' || !/^cleanup-op-[A-Fa-f0-9-]{36}$/u.test(request.params.operationId) ||
          diskCleanupOperations.has(request.params.operationId)) {
        throw new Error('CLEANUP_RULE_ID_INVALID')
      }
      const controller = new AbortController()
      diskCleanupOperations.set(request.params.operationId, controller)
      try { return await requireDiskCleanupService().scan(request.params.ruleIds, controller.signal) }
      finally { diskCleanupOperations.delete(request.params.operationId) }
    }
    case 'cleanup.execute': {
      if (!request.params || Object.keys(request.params).some((key) => key !== 'planId' && key !== 'digest' && key !== 'operationId') ||
          typeof request.params.operationId !== 'string' || !/^cleanup-op-[A-Fa-f0-9-]{36}$/u.test(request.params.operationId) ||
          diskCleanupOperations.has(request.params.operationId)) {
        throw new Error('CLEANUP_PLAN_INVALID')
      }
      const controller = new AbortController()
      diskCleanupOperations.set(request.params.operationId, controller)
      try {
        return await requireDiskCleanupService().execute({
          planId: request.params.planId,
          digest: request.params.digest,
        }, controller.signal)
      } finally { diskCleanupOperations.delete(request.params.operationId) }
    }
    case 'cleanup.cancel': {
      if (!request.params || Object.keys(request.params).some((key) => key !== 'operationId') ||
          typeof request.params.operationId !== 'string' || !/^cleanup-op-[A-Fa-f0-9-]{36}$/u.test(request.params.operationId)) {
        throw new Error('CLEANUP_OPERATION_ID_INVALID')
      }
      const operation = diskCleanupOperations.get(request.params.operationId)
      operation?.abort()
      return { cancelled: Boolean(operation) }
    }
    case 'driver.load':
      return loadAndRestore()
    case 'driver.unload': {
      const { addon, kernel } = requireKernel()
      trustedUnlock(kernel, {
        ttlSeconds: Number(request.params?.ttlSeconds) || 120,
        operation: 'driver_unload',
        target: 'PersonalSafer',
        policyGeneration: getPersistedPolicy().policyGeneration,
      })
      try {
        kernel.disconnect?.()
        const result = addon.dlp.driver_loader.unload()
        if (!result?.success) throw new Error(result?.error || 'DRIVER_UNLOAD_FAILED')
        return result
      } finally {
        kernel.connect?.()
        kernel.relockProtection?.()
      }
    }
    case 'driver.status': {
      const { addon, kernel } = requireKernel()
      return {
        loadState: addon.dlp.driver_loader.getLoadState?.(),
        connection: kernel.getConnectionState?.(),
        status: kernel.getDriverStatus?.(),
      }
    }
    case 'policy.get': {
      const { addon } = requireKernel()
      return {
        ...getPersistedPolicy(),
        ...(addon.dlp.policy_manager.getPolicy?.() || {}),
        fileContentInspection: getPersistedPolicy().fileContentInspection,
        applicationControl: getPersistedPolicy().applicationControl,
        endpointControls: getPersistedPolicy().endpointControls,
        unifiedRules: getPersistedPolicy().unifiedRules,
        httpsInspection: getPersistedPolicy().httpsInspection,
      }
    }
    case 'policy.set': {
      const { addon } = requireKernel()
      const candidate = preparePolicyUpdate(request.params?.policy)
      const result = applyPolicyToKernel(addon, withCommunityReputation(candidate), edrRuntime?.getPolicy())
      if (!result.success) throw new Error(result.error || 'POLICY_UPDATE_FAILED')
      const persisted = persistPolicy({
        ...candidate,
        ...(result.policy || {}),
        fileContentInspection: candidate.fileContentInspection,
        applicationControl: candidate.applicationControl,
        endpointControls: candidate.endpointControls,
        unifiedRules: candidate.unifiedRules,
        httpsInspection: candidate.httpsInspection,
      })
      invalidateFileVerdicts()
      requireKernel().kernel.sendContentHeartbeat?.(persisted.policyGeneration)
      return { ...result, policy: persisted }
    }
    case 'policy.sourceStatus':
      return getPolicySourceStatus()
    case 'policy.refresh':
      return refreshPolicySource()
    case 'quarantine.get':
      return requireKernel().kernel.getQuarantineConfig?.()
    case 'quarantine.set': {
      const ok = requireKernel().kernel.setQuarantineConfig?.(request.params?.config)
      if (!ok) throw new Error('QUARANTINE_UPDATE_FAILED')
      return { success: true }
    }
    case 'protection.status':
      return requireKernel().kernel.getProtectionState?.()
    case 'protection.unlock': {
      imSessionSupervisor?.pause((Number(request.params?.ttlSeconds) || 120) * 1000)
      const { kernel } = requireKernel()
      const requestedOperation = request.params?.operation
      const operation = requestedOperation === 'product_repair' ? 'product_repair' : 'product_uninstall'
      try {
        trustedUnlock(kernel, {
          ttlSeconds: Number(request.params?.ttlSeconds) || 120,
          operation,
          target: 'PersonalSafer',
          policyGeneration: getPersistedPolicy().policyGeneration,
        })
      } catch (error) { imSessionSupervisor?.resume(); throw error }
      return kernel.getProtectionState?.()
    }
    case 'protection.relock': {
      const { kernel } = requireKernel()
      if (!kernel.relockProtection?.()) throw new Error('PROTECTION_RELOCK_FAILED')
      imSessionSupervisor?.resume()
      return kernel.getProtectionState?.()
    }
    case 'events.read': {
      const fileEvents = brokerFileEvents.splice(0, brokerFileEvents.length)
      const netEvents = brokerNetEvents.splice(0, brokerNetEvents.length)
      const edrResponseEvents = brokerEdrResponseEvents.splice(0, brokerEdrResponseEvents.length)
      return { fileEvents, netEvents, edrResponseEvents }
    }
    case 'file.submitVerdict': {
      const ok = requireKernel().kernel.submitFileVerdict?.(request.params?.verdict)
      if (!ok) throw new Error('FILE_VERDICT_REJECTED')
      return { success: true }
    }
    case 'edr.status':
      return requireEdrRuntime().getStatus()
    case 'edr.findings':
      return requireEdrRuntime().getFindings(Math.max(1, Math.min(1000, Number(request.params?.limit) || 200)))
    case 'edr.policy.get':
      return requireEdrRuntime().getPolicy()
    case 'malware.status': {
      return {
        engine: malwareEngine?.health() || { available: false, provider: 'none', version: '', signaturesVersion: '' },
        tasks: malwareScanCoordinator?.listTasks().slice(-100).map(createMalwareScanView) || [],
        quarantineCount: malwareQuarantine?.list()
          .filter((record) => record.restoredAtMs === 0 && record.deletedAtMs === 0).length || 0,
      }
    }
    case 'malware.scan.tasks':
      return malwareScanCoordinator?.listTasks().slice(-100).map(createMalwareScanView) || []
    case 'malware.scan.start': {
      if (!malwareScanCoordinator) throw new Error('MALWARE_SCAN_UNAVAILABLE')
      if (!malwareEngine?.health().available) throw new Error('MALWARE_ENGINE_UNAVAILABLE')
      const type = String(request.params?.type || 'quick') as MalwareScanType
      if (!['quick', 'custom', 'full', 'incremental'].includes(type)) throw new Error('MALWARE_SCAN_TYPE_INVALID')
      const task = malwareScanCoordinator.createTask(type, scanScopes(type, request.params?.scopes), request.params?.exclusions || [])
      void malwareScanCoordinator.run(task.id).catch((error) => console.error('[malware] scan failed:', error))
      return createMalwareScanView(task)
    }
    case 'malware.scan.pause':
      return createMalwareScanView(malwareScanCoordinator?.pause(String(request.params?.id || '')) ||
        (() => { throw new Error('MALWARE_SCAN_UNAVAILABLE') })())
    case 'malware.scan.resume':
      return createMalwareScanView(malwareScanCoordinator?.resume(String(request.params?.id || '')) ||
        (() => { throw new Error('MALWARE_SCAN_UNAVAILABLE') })())
    case 'malware.scan.cancel':
      return createMalwareScanView(malwareScanCoordinator?.cancel(String(request.params?.id || '')) ||
        (() => { throw new Error('MALWARE_SCAN_UNAVAILABLE') })())
    case 'malware.scan.findings': {
      if (!malwareFindingStore) return { items: [], total: 0 }
      const scanTaskId = request.params?.scanTaskId === undefined ? undefined : String(request.params.scanTaskId)
      const verdict = request.params?.verdict === 'suspicious' || request.params?.verdict === 'malicious'
        ? request.params.verdict : undefined
      const statuses = new Set(['recorded', 'quarantined', 'quarantine_failed', 'restored', 'deleted'])
      const status = statuses.has(String(request.params?.status || '')) ? request.params?.status : undefined
      if (scanTaskId !== undefined && !/^scan-[A-Za-z0-9-]{1,123}$/u.test(scanTaskId)) {
        throw new Error('MALWARE_SCAN_ID_INVALID')
      }
      return malwareFindingStore.query({ scanTaskId, verdict, status,
        limit: Math.min(200, Math.max(1, Number(request.params?.limit) || 50)),
        offset: Math.min(1_000_000, Math.max(0, Number(request.params?.offset) || 0)) })
    }
    case 'malware.finding.review': {
      if (!malwareFindingStore) throw new Error('MALWARE_FINDING_STORE_UNAVAILABLE')
      return malwareFindingStore.update(String(request.params?.id || ''), { reviewedAtMs: Date.now() })
    }
    case 'malware.quarantine.list':
      return malwareQuarantine?.list().slice(-1000) || []
    case 'malware.quarantine.restore': {
      if (!malwareQuarantine || !malwareFindingStore) throw new Error('MALWARE_QUARANTINE_UNAVAILABLE')
      const finding = malwareFindingStore.get(String(request.params?.id || ''))
      if (finding.status !== 'quarantined' || !finding.quarantineRecordId) throw new Error('MALWARE_FINDING_NOT_RESTORABLE')
      malwareQuarantine.restore(finding.quarantineRecordId)
      return malwareFindingStore.update(finding.id, { status: 'restored', dispositionAtMs: Date.now() })
    }
    case 'malware.quarantine.purge': {
      if (!malwareQuarantine || !malwareFindingStore) throw new Error('MALWARE_QUARANTINE_UNAVAILABLE')
      const finding = malwareFindingStore.get(String(request.params?.id || ''))
      if (finding.status !== 'quarantined' || !finding.quarantineRecordId) throw new Error('MALWARE_FINDING_NOT_DELETABLE')
      malwareQuarantine.purge(finding.quarantineRecordId)
      return malwareFindingStore.update(finding.id, { status: 'deleted', dispositionAtMs: Date.now() })
    }
    case 'malware.signatures.update': {
      if (!malwareEngine) throw new Error('MALWARE_ENGINE_UNAVAILABLE')
      const result = await malwareEngine.updateSignatures()
      if (result.success) malwareClassificationCache?.clear()
      return result
    }
    case 'web.reputation.status': {
      const web = getPersistedPolicy().webProtection
      return { enabled: web.enabled, version: web.reputationVersion, expiresAtMs: web.reputationExpiresAtMs,
        expired: web.reputationExpiresAtMs > 0 && web.reputationExpiresAtMs <= Date.now(),
        domainCount: web.blockedDomains.length, ipPrefixCount: web.blockedIpPrefixes.length,
        quicMode: web.quicMode, source: getPolicySourceStatus() }
    }
    case 'web.reputation.update':
      return refreshPolicySource()
    case 'community.rules.status':
      return getCommunityRuleStatus()
    case 'community.rules.activate':
      return activateCommunityRules(request.params)
    case 'service.shutdown':
      imSessionSupervisor?.pause()
      setTimeout(() => quitRuntime(), 50)
      return { stopping: true }
    default:
      throw new Error('BROKER_METHOD_NOT_ALLOWED')
  }
}

function requireEdrRuntime(): EdrRuntime {
  if (!edrRuntime) throw new Error('EDR_RUNTIME_UNAVAILABLE')
  return edrRuntime
}

function parseFrozenProcessTargets(record: EdrResponseRecord): Array<{ pid: number; createTimeMs: number }> {
  const raw = String(record.target.processTargetsJson || '')
  if (!raw || createHash('sha256').update(raw, 'utf8').digest('hex') !== record.target.processTargetsSha256) {
    throw new Error('EDR_RESPONSE_TARGET_DIGEST_MISMATCH')
  }
  const values = JSON.parse(raw)
  if (!Array.isArray(values) || values.length < 1 || values.length > 256 ||
      values.length !== Number(record.target.processTargetCount)) throw new Error('EDR_RESPONSE_TARGET_COUNT_INVALID')
  return values.map((value) => {
    const pid = Number(value?.pid)
    const createTimeMs = Number(value?.createTimeMs)
    if (!Number.isInteger(pid) || pid <= 0 || !Number.isSafeInteger(createTimeMs) || createTimeMs <= 0) {
      throw new Error('EDR_RESPONSE_TARGET_INVALID')
    }
    return { pid, createTimeMs }
  })
}

async function executeEdrResponse(record: EdrResponseRecord, signal: AbortSignal): Promise<Record<string, unknown>> {
  if (signal.aborted) throw new Error('EDR_RESPONSE_ABORTED')
  const addon = getAddon()
  if (!addon?.edr) throw new Error('EDR_NATIVE_RESPONSE_UNAVAILABLE')
  if (record.action === 'suspend_process_tree' || record.action === 'terminate_process_tree') {
    const targets = parseFrozenProcessTargets(record)
    const executor = addon.edr.response_executor?.executeProcessAction
    if (!executor) throw new Error('EDR_PROCESS_RESPONSE_UNAVAILABLE')
    const action = record.action === 'suspend_process_tree' ? 'suspend' : 'terminate'
    const result = await executor({ action, targets, deadlineMs: 30_000 })
    if (!result?.success) throw new Error('EDR_PROCESS_RESPONSE_FAILED')
    if (action === 'suspend') {
      const channel = addon.edr.response_channel
      const generation = ++edrResponseGeneration
      if (!channel?.setProcessContainment?.({
        generation,
        policyGeneration: record.policyGeneration,
        expiresAtMs: Date.now() + 30 * 60_000,
        targets,
      })) throw new Error('EDR_PROCESS_CONTAINMENT_FAILED')
      return { success: true, action, targetCount: targets.length, containmentGeneration: generation }
    }
    return { success: true, action, targetCount: targets.length }
  }
  if (record.action === 'quarantine_file') {
    if (!edrRecoveryExecutor) throw new Error('EDR_QUARANTINE_UNAVAILABLE')
    const sourcePath = String(record.target.sourcePath || '')
    const detectedSha256 = String(record.target.evidence_payloadSha256 || record.target.evidence_moduleSha256 ||
      record.target.evidence_sha256 || '').toLowerCase()
    if (!/^[a-f0-9]{64}$/u.test(detectedSha256)) throw new Error('EDR_DETECTED_CONTENT_UNAVAILABLE')
    const expectedIdentity = edrRecoveryExecutor.inspectFile(sourcePath)
    return edrRecoveryExecutor.quarantineFile({
      responseId: record.responseId,
      incidentId: record.incidentId,
      findingId: record.findingId,
      sourcePath,
      actorProcessKey: String(record.target.processKey || ''),
      policyGeneration: record.policyGeneration,
      expectedIdentity,
      detectedSha256,
    })
  }
  if (record.action === 'isolate_network' || record.action === 'release_network') {
    const policy = requireEdrRuntime().getPolicy()
    const endpoints = policy.managementEndpoints.flatMap((endpoint) => {
      const protocols = endpoint.protocol === 'any' ? [6, 17] as const : [endpoint.protocol === 'tcp' ? 6 : 17] as const
      return protocols.map((protocol) => ({
        addressFamily: endpoint.family === 'ipv4' ? 4 as const : 6 as const,
        protocol,
        port: endpoint.port,
        address: endpoint.address,
      }))
    })
    const generation = ++edrResponseGeneration
    const enabled = record.action === 'isolate_network'
    if (!addon.edr.response_channel?.setNetworkIsolation?.({
      generation,
      enabled,
      policyGeneration: record.policyGeneration,
      endpoints,
    })) throw new Error('EDR_NETWORK_ISOLATION_FAILED')
    return { success: true, enabled, generation, managementEndpointCount: policy.managementEndpoints.length }
  }
  if (record.action === 'rollback_persistence') {
    if (!edrRecoveryExecutor) throw new Error('EDR_PERSISTENCE_ROLLBACK_UNAVAILABLE')
    return edrRecoveryExecutor.rollbackPersistence({
      responseId: record.responseId,
      incidentId: record.incidentId,
      findingId: record.findingId,
      actorProcessKey: String(record.target.processKey || ''),
      policyGeneration: record.policyGeneration,
      targetKind: 'registry',
      normalizedTarget: String(record.target.sourcePath || record.target.targetDomain || ''),
      originalType: String(record.target.evidence_originalType || 'registry'),
      originalValueDigest: String(record.target.evidence_beforeDigest || ''),
      aclDigest: String(record.target.evidence_aclDigest || ''),
      trustedBlob: record.target.evidence_trustedBlob === true,
      encryptedBlobRef: String(record.target.evidence_encryptedBlobRef || ''),
    })
  }
  throw new Error('EDR_RESPONSE_ACTION_UNSUPPORTED')
}

function startEdrResponses(storageRoot: string): void {
  const runtime = requireEdrRuntime()
  edrResponseStore = new EdrResponseStore(join(storageRoot, 'responses'))
  const quarantineRoot = isPackagedRuntime() ? join(brokerQuarantineRoot(), 'Edr') : join(storageRoot, 'quarantine')
  edrRecoveryExecutor = new EdrRecoveryExecutor({
    store: edrResponseStore,
    quarantineRoot,
    rollbackPersistence: async (input) => {
      const executor = getAddon()?.edr?.response_executor?.rollbackPersistence
      if (!executor || !edrSignedBaseline) throw new Error('EDR_PERSISTENCE_ROLLBACK_UNSUPPORTED')
      return executor({ encryptedBlob: edrSignedBaseline.readRecoveryBlob(input.encryptedBlobRef) })
    },
  })
  const coordinator = new EdrResponseCoordinator({
    store: edrResponseStore,
    getPolicy: () => runtime.getPolicy(),
    getIncident: (id) => runtime.getIncident(id),
    getFinding: (id) => runtime.getFinding(id),
    getCapabilities: () => runtime.getStatus().capabilities,
    execute: executeEdrResponse,
    audit: (observation: EdrObservation) => runtime.recordResponseObservation(observation),
  })
  edrResponseAdapter = new EdrResponseAdapter({
    coordinator,
    getPolicy: () => runtime.getPolicy(),
    getIncidents: () => runtime.getIncidents(10_000),
    getProcessTreeTargets: (processKey, maxTargets) => runtime.getProcessTreeTargets(processKey, maxTargets),
    onResponse: (record, finding) => {
      finding.evidence = {
        ...finding.evidence,
        responseState: record.state,
        responseAction: record.action,
      }
      runtime.attachResponse(record.incidentId, record.responseId)
      appendBounded(brokerEdrResponseEvents, [{ record, finding, timestampMs: Date.now() }])
      addonDebugLog('edr', `response action=${record.action} state=${record.state} rule=${finding.ruleId} response=${record.responseId}`)
    },
  })
  const addon = getAddon()
  runtime.setCapability('process_response', addon?.edr?.response_executor?.executeProcessAction ? 'active' : 'unsupported',
    addon?.edr?.response_executor?.executeProcessAction ? 'Native PID and create-time response executor ready' : 'Native process response unavailable')
  runtime.setCapability('file_quarantine', 'active', 'Identity-revalidated durable quarantine executor ready')
  runtime.setCapability('network_isolation', addon?.edr?.response_channel?.setNetworkIsolation ? 'active' : 'unsupported',
    addon?.edr?.response_channel?.setNetworkIsolation ? 'Kernel network isolation response channel ready' : 'Kernel network isolation unavailable')
  runtime.setCapability('persistence_recovery',
    addon?.edr?.response_executor?.rollbackPersistence && edrSignedBaseline ? 'active' : 'unsupported',
    addon?.edr?.response_executor?.rollbackPersistence && edrSignedBaseline
      ? 'Native DPAPI-bound persistence value and ACL rollback adapter ready; full-key deletion requires a complete subtree snapshot'
      : 'Native persistence rollback unavailable')
  const health = edrResponseStore.health()
  runtime.setCapability('response_store', health.state, health.details)
}

function startEdrRuntime(storageRoot?: string, eventStorageRoot?: string): void {
  if (edrRuntime) return
  const packaged = isPackagedRuntime()
  const responseRoot = storageRoot || join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'edr')
  let sigmaRules: ImportedSigmaRule[] = []
  try {
    const activeSigma = new CommunityRuleStore(join(responseRoot, 'community-rules')).getActive('sigma')
    sigmaRules = importSigmaRulePack(JSON.parse(readFileSync(activeSigma.entrypoint, 'utf8')))
  } catch (error: any) {
    if (error?.code !== 'ENOENT') console.warn('[edr] community Sigma rules unavailable:', error?.message || error)
  }
  const localSensorProcess = packaged ? new EdrLocalSensorProcess({
    executablePath: runtimeExecutablePath(),
    brokerEntryPath: join(runtimeResourcesPath(), 'broker-runtime', 'broker_entry.js'),
    onDiagnostic: (message) => console.log(`[broker] ${message}`),
  }) : null
  const trustedProductPaths = [
    runtimeExecutablePath(),
    join(runtimeResourcesPath(), 'broker', 'PersonalSaferBroker.exe'),
  ]
  const trustedProductIdentities = trustedProductPaths.flatMap((path) => {
    const sha256 = resolveFileIdentity(path).sha256
    return sha256 ? [{ path, sha256 }] : []
  })
  edrIngestion = new EdrIngestion()
  edrRuntime = new EdrRuntime({
    processProvider: () => {
      const sensor = getAddon()?.edr?.process_sensor
      if (!sensor?.enumerateProcesses) throw new Error('EDR_PROCESS_SENSOR_UNAVAILABLE')
      return sensor.enumerateProcesses()
    },
    storageRoot,
    eventStore: eventStorageRoot ? new EdrEventStore(eventStorageRoot) : undefined,
    identityResolver: (pid, processName, createTimeMs) => resolveProcessIdentity(pid, processName, createTimeMs),
    fileIdentityResolver: (path) => resolveFileIdentity(path),
    trustedProductIdentities,
    trustedSystemPathPrefixes: [process.env.SystemRoot || 'C:\\Windows'],
    trustedProductChildExecutables: [
      'cmd.exe', 'conhost.exe', 'fltmc.exe', 'icacls.exe', 'powershell.exe', 'sc.exe', 'taskkill.exe',
    ],
    sigmaRules,
  })
  const localSensorAddon = getAddon()?.edr?.local_sensor
  try {
    edrSignedBaseline = localSensorAddon?.sealBaselineKey && localSensorAddon?.unsealBaselineKey
      ? new EdrSignedBaselineStore(join(responseRoot, 'signed-baseline'), {
        sealKey: (value) => Buffer.from(localSensorAddon.sealBaselineKey(value)).toString('base64'),
        unsealKey: (value) => Buffer.from(localSensorAddon.unsealBaselineKey(Buffer.from(value, 'base64'))),
      })
      : null
  } catch (error: any) {
    edrSignedBaseline = null
    edrRuntime.setCapability('signed_persistence_baseline', 'degraded',
      `Signed baseline initialization failed without stopping the broker: ${error?.message || String(error)}`)
  }
  startEdrResponses(responseRoot)
  startMalwareProtection(responseRoot)
  edrRuntime.setCapability('event_transport', 'unsupported', 'Waiting for the EDR V2 driver transport')
  edrRuntime.start()
  const unsupportedSnapshot = (details: string): EdrLocalSensorSnapshot => ({
    tasks: { state: 'unsupported', details, items: [] },
    wmi: { state: 'unsupported', details, items: [] },
    accounts: { state: 'unsupported', details, items: [] },
    persistence: { state: 'unsupported', details, items: [] },
  })
  edrLocalSensors = new EdrLocalSensors({
    capture: async () => {
      if (packaged && localSensorProcess) {
        try {
          return await localSensorProcess.capture(!edrSignedBaseline?.load())
        } catch (error: any) {
          console.warn('[broker] local sensor worker failed:', error?.message || String(error))
          throw error
        }
      }
      const capture = getAddon()?.edr?.local_sensor?.captureSnapshot
      return capture
        ? capture({ includeRecoveryBlobs: !edrSignedBaseline?.load() })
        : unsupportedSnapshot('EDR native local sensor is unavailable')
    },
    setCapability: (id, state, details) => edrRuntime?.setCapability(id, state, details),
    resolveProcessKey: (pid, timestampMs) => edrRuntime?.resolveProcessKey(pid, timestampMs) || null,
    baselineStore: edrSignedBaseline || undefined,
    resolvePersistenceActor: (id, family, timestampMs) =>
      edrRuntime?.resolvePersistenceActor(id, family, timestampMs) || null,
  })
  edrLocalSensors.start((observations) => {
    const runtime = edrRuntime
    if (!runtime) return
    for (const observation of observations) logEdrFindings(runtime.ingestLocalObservation(observation))
  })
}

function quickScanScopes(): string[] {
  const scopes = new Set<string>()
  const systemDrive = process.env.SystemDrive || 'C:'
  scopes.add(join(process.env.SystemRoot || `${systemDrive}\\Windows`, 'Temp'))
  const usersRoot = join(systemDrive, 'Users')
  try {
    for (const entry of readdirSync(usersRoot, { withFileTypes: true })) {
      if (!entry.isDirectory() || /^(default|public|all users)$/i.test(entry.name)) continue
      scopes.add(join(usersRoot, entry.name, 'Downloads'))
      scopes.add(join(usersRoot, entry.name, 'AppData', 'Local', 'Temp'))
    }
  } catch {}
  return [...scopes].filter(existsSync)
}

function scanScopes(type: MalwareScanType, requested: unknown): string[] {
  if (type === 'quick') {
    const configured = getPersistedPolicy().malwareProtection?.quickScan?.paths || []
    return configured.length > 0 ? configured : quickScanScopes()
  }
  if (type === 'full' || type === 'incremental') {
    const fixedVolumes = getAddon()?.edr?.usn_journal?.enumerateFixedVolumes?.() || []
    return fixedVolumes.length > 0 ? fixedVolumes : [`${process.env.SystemDrive || 'C:'}\\`]
  }
  if (!Array.isArray(requested) || requested.length === 0) throw new Error('MALWARE_SCAN_SCOPE_REQUIRED')
  return requested.map((path) => String(path)).slice(0, 256)
}

function startMalwareProtection(storageRoot: string): void {
  if (malwareEngine) return
  const policy = getPersistedPolicy().malwareProtection
  const adapters: any[] = []
  const addon = getAddon()
  const packagedRuntime = loadLocalMalwareRuntime(isPackagedRuntime() ? runtimeResourcesPath() : process.cwd())
  if (policy.engine.providers.includes('amsi') && addon?.edr?.malware_engine) {
    adapters.push(new NativeAmsiMalwareEngine(addon.edr.malware_engine))
  }
  if (policy.engine.providers.includes('defender')) adapters.push(new DefenderMalwareEngine())
  if (policy.engine.providers.includes('yara_x')) {
    const ruleStore = new CommunityRuleStore(join(storageRoot, 'community-rules'))
    let activeRules: { entrypoint: string; version: string } = {
      entrypoint: join(storageRoot, 'community-rules', 'unavailable.yar'),
      version: '',
    }
    try {
      activeRules = ruleStore.getActive('yara-x')
    } catch (error: any) {
      console.warn('[malware] YARA-X rules unavailable:', error?.message || error)
      if (packagedRuntime.available) {
        activeRules = { entrypoint: packagedRuntime.yaraX.rulesPath, version: packagedRuntime.version }
      }
    }
    adapters.push(new YaraXProcessMalwareEngine({
      executable: policy.engine.yaraX.executablePath || packagedRuntime.yaraX.executablePath,
      executableSha256: policy.engine.yaraX.executableSha256 || packagedRuntime.yaraX.executableSha256,
      rulesPath: activeRules.entrypoint,
      signaturesVersion: activeRules.version,
      maxFileBytes: policy.engine.yaraX.maxFileBytes,
    }))
  }
  if (policy.engine.providers.includes('clamav')) {
    const clamAvDatabasePath = join(storageRoot, 'malware-signatures', 'clamav')
    const clamAvConfigPath = join(storageRoot, 'malware-signatures', 'freshclam.conf')
    mkdirSync(clamAvDatabasePath, { recursive: true })
    if (!existsSync(clamAvConfigPath)) {
      writeFileSync(clamAvConfigPath, [
        `DatabaseDirectory ${clamAvDatabasePath}`,
        'DatabaseMirror database.clamav.net',
        'Checks 12',
        'LogTime yes',
        '',
      ].join('\r\n'), { encoding: 'ascii', flag: 'wx' })
    }
    adapters.push(new ClamAvProcessMalwareEngine({
      scannerPath: policy.engine.clamAv.scannerPath || packagedRuntime.clamAv.scannerPath,
      scannerSha256: policy.engine.clamAv.scannerSha256 || packagedRuntime.clamAv.scannerSha256,
      updaterPath: policy.engine.clamAv.updaterPath || packagedRuntime.clamAv.updaterPath,
      updaterSha256: policy.engine.clamAv.updaterSha256 || packagedRuntime.clamAv.updaterSha256,
      signaturesVersion: policy.engine.clamAv.signaturesVersion || packagedRuntime.version,
      databasePath: clamAvDatabasePath,
      updaterConfigPath: clamAvConfigPath,
      maxFileBytes: policy.engine.clamAv.maxFileBytes,
    }))
  }
  if (policy.engine.providers.includes('oem')) {
    const oem = createOemMalwareEngine(policy.engine.oemProviderId)
    if (oem) adapters.push(oem)
    else if (policy.engine.oemRequired) throw new Error('MALWARE_OEM_PROVIDER_REQUIRED')
  }
  if (adapters.length === 0) throw new Error('MALWARE_LOCAL_PROVIDER_REQUIRED')
  malwareEngine = new CompositeMalwareEngine(adapters)
  const malwareQuarantineRoot = isPackagedRuntime()
    ? join(brokerQuarantineRoot(), 'Malware')
    : join(storageRoot, 'malware-quarantine')
  malwareQuarantine = new MalwareQuarantine(malwareQuarantineRoot)
  malwareClassificationCache = new MalwareClassificationCache(join(storageRoot, 'malware-cache'))
  const store = new MalwareScanStore(join(storageRoot, 'malware-scans'))
  malwareFindingStore = new MalwareScanFindingStore(join(storageRoot, 'malware-scan-findings'))
  malwareScanCoordinator = new MalwareScanCoordinator({
    engine: malwareEngine,
    store,
    findingStore: malwareFindingStore,
    quarantine: (path, result, taskId) => {
      if (!malwareQuarantine) throw new Error('MALWARE_QUARANTINE_UNAVAILABLE')
      return malwareQuarantine.quarantine(path,
        { threatName: result.threatName, engine: result.engine, scanTaskId: taskId })
    },
    policy: policy.resourceBudget,
    usnJournal: new UsnJournalReader(addon?.edr?.usn_journal),
  })
  malwareScanCoordinator.configureSchedules(policy.schedules, (type) => scanScopes(type, []))
  for (const task of malwareScanCoordinator.listTasks().filter((item) => item.state === 'queued')) {
    void malwareScanCoordinator.run(task.id).catch((error) => console.error('[malware] resumed scan failed:', error))
  }
  const health = malwareEngine.health()
  console.log(`[malware] provider status configured=${policy.engine.providers.join(',') || 'none'} ` +
    `runtime=${packagedRuntime.available ? packagedRuntime.version : packagedRuntime.details} ` +
    `active=${health.provider || 'none'} details=${health.details || 'ready'}`)
  edrRuntime?.setCapability('amsi_sensor', health.available ? 'active' : 'degraded',
    health.available ? `Malware providers active: ${health.provider}` : health.details || 'No malware provider is available')
  scheduleMalwareSignatureUpdate(1_000)
}

function scheduleMalwareSignatureUpdate(delayMs = 60_000): void {
  if (malwareSignatureUpdateTimer) clearTimeout(malwareSignatureUpdateTimer)
  malwareSignatureUpdateTimer = setTimeout(async () => {
    malwareSignatureUpdateTimer = null
    const engine = malwareEngine
    if (engine) {
      try {
        const result = await engine.updateSignatures()
        if (result.success) malwareClassificationCache?.clear()
        else console.warn('[malware] scheduled signature update failed:', result.details)
      } catch (error: any) {
        console.warn('[malware] scheduled signature update failed:', error?.message || error)
      }
    }
    if (malwareEngine) scheduleMalwareSignatureUpdate(12 * 60 * 60_000)
  }, Math.max(1_000, delayMs))
  malwareSignatureUpdateTimer.unref?.()
}

function respond(socket: Socket, response: BrokerResponse): void {
  socket.end(`${JSON.stringify(response)}\n`)
}

function handleConnection(socket: Socket): void {
  socket.setEncoding('utf8')
  let input = ''
  let handled = false
  const timeout = setTimeout(() => socket.destroy(), 10_000)
  const finishConnection = () => clearTimeout(timeout)
  socket.once('error', (error: NodeJS.ErrnoException) => {
    finishConnection()
    if (!['ECONNRESET', 'EPIPE'].includes(error.code || '')) {
      console.warn('[broker] client pipe error:', error.message)
    }
  })
  socket.once('close', finishConnection)
  socket.once('end', finishConnection)
  socket.on('data', (chunk) => {
    if (handled) return
    input += chunk
    if (input.length > 1024 * 1024) {
      handled = true
      clearTimeout(timeout)
      socket.destroy()
      return
    }
    const newline = input.indexOf('\n')
    if (newline < 0) return
    handled = true
    clearTimeout(timeout)
    let request: BrokerRequest
    try {
      request = JSON.parse(input.slice(0, newline))
    } catch {
      respond(socket, { version: BROKER_PROTOCOL_VERSION, id: '', success: false, error: 'INVALID_JSON' })
      return
    }
    void authorizeAndDispatch(request, brokerAuthorizer, dispatch).then(
      (result) => respond(socket, { version: BROKER_PROTOCOL_VERSION, id: request.id, success: true, result }),
      (error: any) => respond(socket, {
        version: BROKER_PROTOCOL_VERSION,
        id: request.id,
        success: false,
        error: error?.message || String(error),
      }),
    )
  })
}

async function initializeBrokerRuntime(packaged: boolean): Promise<void> {
  brokerRuntimeInitializationTimer = null
  if (brokerRuntimeInitializationState === 'ready' || brokerRuntimeInitializationState === 'initializing') return
  brokerRuntimeInitializationState = 'initializing'
  try {
    console.log('[broker] runtime initialization stage=core-storage')
    if (packaged) await initializeCoreStorage(brokerQuarantineRoot())
    console.log('[broker] runtime initialization stage=policy-store')
    initializePolicyStore()
    const edrStorageRoot = brokerEdrStorageRoot()
    console.log('[broker] runtime initialization stage=policy-restore')
    const cacheRestore = packaged ? restoreCachedPolicyFromSource() : { restored: false }
    if ('error' in cacheRestore && cacheRestore.error) {
      console.warn('[broker] policy source cache restore failed:', cacheRestore.error)
    }
    if (packaged) {
      startManagedAgentRuntime({
        agentVersion: '1.0.0.14',
        callbacks: {
          applyPolicy: async (projection: ManagedPolicyRuntimeProjection) => {
            const { addon, kernel } = requireKernel()
            const result = applyPolicyToKernel(addon, withCommunityReputation(projection.protectionPolicy), projection.edrPolicy)
            if (!result.success) throw new Error(result.error || 'MANAGED_POLICY_APPLY_FAILED')
            persistPolicy({ ...projection.protectionPolicy, ...(result.policy || {}) })
            edrRuntime?.setPolicy(projection.edrPolicy)
            invalidateFileVerdicts()
            kernel.sendContentHeartbeat?.(projection.generation)
          },
          executeTask: (task) => executeBoundedManagementTask(task, (method, params) => dispatch({
            version: BROKER_PROTOCOL_VERSION, id: `management-${Date.now()}`, method: method as BrokerRequest['method'], params,
          })),
          health: async () => {
            const driver = getAddon()?.dlp?.driver_loader?.getLoadState?.()
            const state = driver?.serviceRunning && driver?.deviceReachable ? 'protected' : 'repair_required'
            return { state, policyGeneration: getPersistedPolicy().policyGeneration,
              payload: { driver, edr: edrRuntime?.getStatus() || null, policySource: getPolicySourceStatus() } }
          },
        },
      })
    }
    if (packaged) {
      console.log('[broker] runtime initialization stage=driver-restore')
      await loadAndRestore(true, 'edrPolicy' in cacheRestore ? cacheRestore.edrPolicy : undefined)
    }
    try {
      console.log('[broker] runtime initialization stage=managed-storage')
      const eventStorageRoot = packaged
        ? await initializeManagedStorage(brokerQuarantineRoot())
        : undefined
      console.log('[broker] runtime initialization stage=edr-runtime')
      startEdrRuntime(edrStorageRoot, eventStorageRoot)
      if ('edrPolicy' in cacheRestore && cacheRestore.edrPolicy) {
        requireEdrRuntime().setPolicy(cacheRestore.edrPolicy)
      }
    } catch (error: any) {
      console.error('[broker] EDR runtime initialization degraded; driver protection remains active:', error?.stack || error)
    }
    console.log('[broker] runtime initialization stage=policy-source')
    startPolicySource(async (policy, signedEdrPolicy) => {
      const { addon, kernel } = requireKernel()
      const result = applyPolicyToKernel(addon, withCommunityReputation(policy), signedEdrPolicy)
      if (!result.success) throw new Error(result.error || 'POLICY_SOURCE_APPLY_FAILED')
      if (signedEdrPolicy) edrRuntime?.setPolicy(signedEdrPolicy)
      invalidateFileVerdicts()
      kernel.sendContentHeartbeat?.(policy.policyGeneration)
      addonDebugLog('broker', `central policy applied generation=${policy.policyGeneration}`)
    })
    brokerRuntimeInitializationState = 'ready'
    startEndpointControls({ scope: 'system' })
    console.log('[broker] runtime initialization completed')
  } catch (error: any) {
    brokerRuntimeInitializationState = 'degraded'
    console.error('[broker] runtime initialization failed; control pipe remains available:', error?.stack || error)
  }
}

function scheduleBrokerRuntimeInitialization(packaged: boolean): void {
  if (!packaged || brokerRuntimeInitializationTimer) return
  brokerRuntimeInitializationTimer = setTimeout(
    () => void initializeBrokerRuntime(packaged),
    BROKER_RUNTIME_INITIALIZATION_DELAY_MS,
  )
}

function startImSessionSupervisor(): void {
  if (imSessionSupervisor || !isPackagedRuntime()) return
  const addon = getAddon()
  const launcher = addon?.client_autostart
  const resolver = addon?.dlp?.identity_resolver
  if (!launcher?.activeSession || !launcher.launch || !resolver?.resolveProcess) return
  const bootstrapRoot = join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'im-sessions')
  const matchesAgent = (identity: ImAgentProcess): boolean => {
    const actual = resolver.resolveProcess(identity.processId, identity.processCreateTimeMs)
    return actual?.available === true && actual.sessionId === identity.sessionId && actual.userSid === identity.userSid &&
      String(actual.imagePath || '').toLowerCase() === runtimeExecutablePath().toLowerCase()
  }
  mkdirSync(bootstrapRoot, { recursive: true })
  const secureBootstrap = (value: { sessionId: number; userSid: string; token: string; entryPath: string }): string => {
    const path = join(bootstrapRoot, `session-${value.sessionId}-${randomUUID()}.json`)
    if (!addon?.im_text?.writeBootstrap) throw new Error('IM_BOOTSTRAP_NATIVE_UNAVAILABLE')
    const content = Buffer.from(JSON.stringify({ schemaVersion: 1, ...value }), 'utf8')
    try { if (!addon.im_text.writeBootstrap({ path, userSid: value.userSid, content })) throw new Error('IM_BOOTSTRAP_WRITE_FAILED') }
    finally { content.fill(0) }
    imBootstrapPaths.set(value.sessionId, path)
    return path
  }
  imSessionSupervisor = new ImSessionSupervisorFleet(() => launcher.sessions(), active => new ImSessionSupervisor({ executablePath: runtimeExecutablePath(),
    entryPath: join(runtimeResourcesPath(), 'im-runtime', 'im_agent_entry.js') }, {
    now: Date.now,
    activeSession: () => ({ success: true, ...active }),
    processAlive: matchesAgent,
    ready: identity => imSessionHealthReady(identity.sessionId),
    writeBootstrap: secureBootstrap,
    launch: input => {
      const result = launcher.launch({ ...input, sessionId: active.sessionId })
      const actual = result.success ? resolver.resolveProcess(result.processId) : null
      return { ...result, processCreateTimeMs: Number(actual?.createTimeMs) || 0 }
    },
    registerAuth: value => {
      const index = imSessionAuth.findIndex(item => item.sessionId === value.sessionId)
      if (index >= 0) imSessionAuth.splice(index, 1)
      imSessionAuth.push(value)
    },
    revokeAuth: sessionId => {
      clearImSessionHealth(sessionId)
      const index = imSessionAuth.findIndex(item => item.sessionId === sessionId)
      if (index >= 0) { imSessionAuth[index].token.fill(0); imSessionAuth.splice(index, 1) }
      const path = imBootstrapPaths.get(sessionId)
      if (path) { rmSync(path, { force: true }); imBootstrapPaths.delete(sessionId) }
    },
    terminate: identity => {
      if (!matchesAgent(identity)) return
      const result = launcher.stopVerified({ ...identity, executablePath: runtimeExecutablePath() })
      if (!result?.success) throw new Error(`IM_AGENT_STOP_FAILED:${result?.win32Error || 0}`)
    },
  }), () => addon?.dlp.kernel_comm.getProtectionState?.()?.locked === true)
  imSessionSupervisor.tick()
  imSessionSupervisorTimer = setInterval(() => imSessionSupervisor?.tick(), 1000)
}

export async function startSystemBroker(): Promise<void> {
  if (brokerServer) return
  if (isPackagedRuntime() && !isRunningAsLocalSystem()) {
    throw new Error('SYSTEM_BROKER_REQUIRES_LOCAL_SYSTEM')
  }
  const packaged = isPackagedRuntime()
  const brokerAuthToken = loadBrokerAuthToken()
  const maintenanceAuthToken = loadMaintenanceHostAuthToken()
  if (packaged && !brokerAuthToken) throw new Error('BROKER_AUTH_TOKEN_UNAVAILABLE')
  brokerAuthorizer = new BrokerAuthorizer(brokerAuthToken, { maintenanceToken: maintenanceAuthToken,
    imSessions: imSessionAuth })
  uninstallAuthorizationVerifier = null
  brokerRuntimeInitializationState = 'stopped'
  if (!packaged) await initializeBrokerRuntime(packaged)
  startedAt = Date.now()
  const server = createServer(handleConnection)
  brokerServer = server
  server.on('error', (error) => console.error('[broker] pipe error:', error))
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve)
      server.once('error', reject)
      server.listen(BROKER_PIPE_PATH)
    })
  } catch (error) {
    brokerServer = null
    edrRuntime?.stop()
    edrRuntime = null
    edrIngestion = null
    edrLocalSensors?.stop()
    edrLocalSensors = null
    try { server.close() } catch {}
    throw error
  }
  console.log(`[broker] listening on ${BROKER_PIPE_PATH}`)
  scheduleBrokerRuntimeInitialization(packaged)
  startImSessionSupervisor()
}

export async function stopSystemBroker(): Promise<void> {
  stopEndpointControls()
  stopManagedAgentRuntime()
  if (imSessionSupervisorTimer) clearInterval(imSessionSupervisorTimer)
  imSessionSupervisorTimer = null
  imSessionSupervisor?.stop()
  imSessionSupervisor = null
  for (const session of imSessionAuth) session.token.fill(0)
  imSessionAuth.splice(0)
  brokerAuthorizer = new BrokerAuthorizer(null)
  uninstallAuthorizationVerifier = null
  if (brokerRuntimeInitializationTimer) clearTimeout(brokerRuntimeInitializationTimer)
  if (communityReputationExpiryTimer) clearTimeout(communityReputationExpiryTimer)
  if (malwareSignatureUpdateTimer) clearTimeout(malwareSignatureUpdateTimer)
  brokerRuntimeInitializationTimer = null
  communityReputationExpiryTimer = null
  malwareSignatureUpdateTimer = null
  brokerRuntimeInitializationState = 'stopped'
  edrLocalSensors?.stop()
  edrLocalSensors = null
  edrRuntime?.stop()
  edrRuntime = null
  edrIngestion = null
  edrResponseAdapter = null
  edrResponseStore = null
  edrRecoveryExecutor = null
  try { await malwareScanCoordinator?.shutdown() } catch {}
  malwareScanCoordinator = null
  malwareFindingStore = null
  malwareEngine = null
  malwareQuarantine = null
  malwareClassificationCache = null
  try { await edrResponseQueue } catch {}
  edrResponseQueue = Promise.resolve()
  const server = brokerServer
  brokerServer = null
  if (!server) return
  eventPumpActive = false
  stopPolicySource()
  await new Promise<void>((resolve) => server.close(() => resolve()))
  if (eventPumpPromise) {
    try { await eventPumpPromise } catch {}
    eventPumpPromise = null
  }
  try { getAddon()?.dlp?.kernel_comm?.disconnect?.() } catch {}
}
