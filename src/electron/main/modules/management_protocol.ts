export const MAX_CONTROL_MESSAGE_BYTES = 64 * 1024
export const MAX_TASK_PAYLOAD_BYTES = 64 * 1024
export const MANAGEMENT_PROTOCOL_VERSION = 1

export type RemoteTaskType =
  | 'policy_refresh' | 'quick_scan' | 'full_scan' | 'signature_update' | 'diagnostics'
  | 'file_quarantine' | 'file_restore' | 'process_terminate' | 'network_isolate'
  | 'network_release' | 'client_repair' | 'client_upgrade'

export type ManagementControlMessage =
  | { type: 'policy_available'; messageId: string; generation: number; issuedAt: string }
  | { type: 'task_available'; messageId: string; taskIds: string[]; issuedAt: string }
  | { type: 'heartbeat'; messageId: string; issuedAt: string }
  | { type: 'heartbeat_ack'; messageId: string; issuedAt: string; serverTime: string }
  | { type: 'certificate_rotation_required'; messageId: string; issuedAt: string }
  | { type: 'reconnect'; messageId: string; issuedAt: string; delaySeconds: number }

export interface ManagementHello {
  type: 'hello'
  protocolVersion: 1
  deviceId: string
  agentVersion: string
  policyGeneration: number
}

export interface RemoteTaskEnvelope {
  taskId: string
  tenantId: string
  deviceId: string
  type: RemoteTaskType
  issuedAt: string
  expiresAt: string
  nonce: string
  requiredPolicyGeneration: number
  payload: Record<string, unknown>
  signature: { algorithm: 'ed25519'; keyId: string; value: string }
}

const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const VERSION = /^\d+\.\d+\.\d+(?:\.\d+)?$/u
const TASK_TYPES = new Set<RemoteTaskType>([
  'policy_refresh', 'quick_scan', 'full_scan', 'signature_update', 'diagnostics', 'file_quarantine',
  'file_restore', 'process_terminate', 'network_isolate', 'network_release', 'client_repair', 'client_upgrade',
])
const FORBIDDEN_FIELDS = new Set(['powershell', 'shell', 'script', 'command', 'cmd'])

function record(value: unknown, code: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new Error(code)
  return value as Record<string, unknown>
}
function id(value: unknown, code: string): string {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) throw new Error(code)
  return value
}
function integer(value: unknown, code: string): number {
  if (!Number.isSafeInteger(value) || Number(value) < 0) throw new Error(code)
  return Number(value)
}
function iso(value: unknown, code: string): string {
  if (typeof value !== 'string' || value.length > 64 || !Number.isFinite(Date.parse(value))) throw new Error(code)
  return new Date(value).toISOString()
}
function assertPayload(value: unknown, depth = 0): void {
  if (depth > 8) throw new Error('MANAGEMENT_TASK_PAYLOAD_DEPTH')
  if (value === null || typeof value === 'string' || typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isFinite(value))) return
  if (Array.isArray(value)) {
    if (value.length > 256) throw new Error('MANAGEMENT_TASK_PAYLOAD_ITEMS')
    value.forEach((item) => assertPayload(item, depth + 1)); return
  }
  const object = record(value, 'MANAGEMENT_TASK_PAYLOAD_INVALID')
  for (const [key, item] of Object.entries(object)) {
    if (FORBIDDEN_FIELDS.has(key.toLocaleLowerCase('en-US'))) throw new Error('MANAGEMENT_TASK_FIELD_FORBIDDEN')
    assertPayload(item, depth + 1)
  }
}

export function createManagementHello(deviceId: string, agentVersion: string, policyGeneration: number): ManagementHello {
  if (!VERSION.test(agentVersion)) throw new Error('MANAGEMENT_AGENT_VERSION_INVALID')
  return { type: 'hello', protocolVersion: 1, deviceId: id(deviceId, 'MANAGEMENT_DEVICE_ID_INVALID'),
    agentVersion, policyGeneration: integer(policyGeneration, 'MANAGEMENT_POLICY_GENERATION_INVALID') }
}

export function parseManagementControlMessage(value: unknown): ManagementControlMessage {
  const message = record(value, 'MANAGEMENT_CONTROL_INVALID')
  const type = message.type
  const common = { messageId: id(message.messageId, 'MANAGEMENT_MESSAGE_ID_INVALID'),
    issuedAt: iso(message.issuedAt, 'MANAGEMENT_MESSAGE_TIME_INVALID') }
  if (type === 'policy_available') return { type, ...common,
    generation: integer(message.generation, 'MANAGEMENT_GENERATION_INVALID') }
  if (type === 'task_available') {
    if (!Array.isArray(message.taskIds) || message.taskIds.length > 128) throw new Error('MANAGEMENT_TASK_IDS_INVALID')
    return { type, ...common, taskIds: message.taskIds.map((item) => id(item, 'MANAGEMENT_TASK_ID_INVALID')) }
  }
  if (type === 'heartbeat') return { type, ...common }
  if (type === 'heartbeat_ack') return { type, ...common,
    serverTime: iso(message.serverTime, 'MANAGEMENT_SERVER_TIME_INVALID') }
  if (type === 'certificate_rotation_required') return { type, ...common }
  if (type === 'reconnect') {
    const delaySeconds = integer(message.delaySeconds, 'MANAGEMENT_RECONNECT_DELAY_INVALID')
    if (delaySeconds < 1 || delaySeconds > 3600) throw new Error('MANAGEMENT_RECONNECT_DELAY_INVALID')
    return { type, ...common, delaySeconds }
  }
  throw new Error('MANAGEMENT_CONTROL_TYPE_UNSUPPORTED')
}

export function parseRemoteTaskEnvelope(value: unknown): RemoteTaskEnvelope {
  const task = record(value, 'MANAGEMENT_TASK_INVALID')
  if (typeof task.type !== 'string' || !TASK_TYPES.has(task.type as RemoteTaskType)) throw new Error('MANAGEMENT_TASK_TYPE_INVALID')
  const payload = record(task.payload, 'MANAGEMENT_TASK_PAYLOAD_INVALID')
  assertPayload(payload)
  if (Buffer.byteLength(JSON.stringify(payload), 'utf8') > MAX_TASK_PAYLOAD_BYTES) throw new Error('MANAGEMENT_TASK_PAYLOAD_SIZE')
  const signature = record(task.signature, 'MANAGEMENT_TASK_SIGNATURE_INVALID')
  if (signature.algorithm !== 'ed25519' || typeof signature.value !== 'string' ||
      !/^[A-Za-z0-9+/]+={0,2}$/u.test(signature.value) || signature.value.length > 8192) {
    throw new Error('MANAGEMENT_TASK_SIGNATURE_INVALID')
  }
  const issuedAt = iso(task.issuedAt, 'MANAGEMENT_TASK_ISSUED_AT_INVALID')
  const expiresAt = iso(task.expiresAt, 'MANAGEMENT_TASK_EXPIRES_AT_INVALID')
  if (Date.parse(expiresAt) <= Date.parse(issuedAt)) throw new Error('MANAGEMENT_TASK_EXPIRY_INVALID')
  return {
    taskId: id(task.taskId, 'MANAGEMENT_TASK_ID_INVALID'), tenantId: id(task.tenantId, 'MANAGEMENT_TENANT_INVALID'),
    deviceId: id(task.deviceId, 'MANAGEMENT_DEVICE_ID_INVALID'), type: task.type as RemoteTaskType, issuedAt, expiresAt,
    nonce: id(task.nonce, 'MANAGEMENT_TASK_NONCE_INVALID'),
    requiredPolicyGeneration: integer(task.requiredPolicyGeneration, 'MANAGEMENT_TASK_GENERATION_INVALID'),
    payload: structuredClone(payload), signature: { algorithm: 'ed25519',
      keyId: id(signature.keyId, 'MANAGEMENT_TASK_KEY_ID_INVALID'), value: signature.value },
  }
}
