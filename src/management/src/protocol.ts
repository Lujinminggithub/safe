export const REMOTE_TASK_TYPES = [
  'policy_refresh',
  'quick_scan',
  'full_scan',
  'signature_update',
  'diagnostics',
  'file_quarantine',
  'file_restore',
  'process_terminate',
  'network_isolate',
  'network_release',
  'client_repair',
  'client_upgrade',
] as const

export type RemoteTaskType = typeof REMOTE_TASK_TYPES[number]

export interface AgentHello {
  type: 'hello'
  protocolVersion: 1
  deviceId: string
  agentVersion: string
  policyGeneration: number
}

export type ControlMessage =
  | { type: 'policy_available'; messageId: string; generation: number; issuedAt: string }
  | { type: 'task_available'; messageId: string; taskIds: string[]; issuedAt: string }
  | { type: 'heartbeat'; messageId: string; issuedAt: string }
  | { type: 'heartbeat_ack'; messageId: string; issuedAt: string; serverTime: string }
  | { type: 'certificate_rotation_required'; messageId: string; issuedAt: string }
  | { type: 'reconnect'; messageId: string; issuedAt: string; delaySeconds: number }
  | { type: 'server_notice'; messageId: string; issuedAt: string; severity: 'info' | 'warning'; text: string }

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
  signature: {
    algorithm: 'ed25519'
    keyId: string
    value: string
  }
}

const MAX_IDENTIFIER_LENGTH = 128
const MAX_VERSION_LENGTH = 64
const MAX_NOTICE_LENGTH = 512
const MAX_TASK_IDS = 128
const MAX_PAYLOAD_BYTES = 64 * 1024
const MAX_SIGNATURE_LENGTH = 8192
const MAX_JSON_DEPTH = 8
const MAX_JSON_ITEMS = 256
const FORBIDDEN_PAYLOAD_FIELDS = new Set(['command', 'script', 'shell', 'powershell', 'cmd'])
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u
const VERSION_PATTERN = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))?$/u

function record(value: unknown, code: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(code)
  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) throw new Error(code)
  return value as Record<string, unknown>
}

function assertKnownFields(value: Record<string, unknown>, fields: readonly string[], code: string): void {
  const known = new Set(fields)
  for (const field of Object.keys(value)) {
    if (!known.has(field)) throw new Error(`${code}:${field.slice(0, 64)}`)
  }
}

function identifier(value: unknown, code: string): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_IDENTIFIER_LENGTH ||
      !/^[A-Za-z0-9._:-]+$/u.test(value)) throw new Error(code)
  return value
}

function dateTime(value: unknown, code: string): string {
  if (typeof value !== 'string' || value.length > 64 || !Number.isFinite(Date.parse(value))) throw new Error(code)
  return new Date(value).toISOString()
}

function nonNegativeInteger(value: unknown, code: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) throw new Error(code)
  return value as number
}

function positiveInteger(value: unknown, code: string, maximum = Number.MAX_SAFE_INTEGER): number {
  if (!Number.isSafeInteger(value) || (value as number) < 1 || (value as number) > maximum) throw new Error(code)
  return value as number
}

function assertPayloadValue(value: unknown, depth = 0): void {
  if (depth > MAX_JSON_DEPTH) throw new Error('TASK_PAYLOAD_DEPTH_EXCEEDED')
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return
  if (typeof value === 'number' && Number.isFinite(value)) return
  if (Array.isArray(value)) {
    if (value.length > MAX_JSON_ITEMS) throw new Error('TASK_PAYLOAD_ITEMS_EXCEEDED')
    for (const item of value) assertPayloadValue(item, depth + 1)
    return
  }
  const object = record(value, 'TASK_PAYLOAD_INVALID')
  const keys = Object.keys(object)
  if (keys.length > MAX_JSON_ITEMS) throw new Error('TASK_PAYLOAD_ITEMS_EXCEEDED')
  for (const key of keys) {
    if (FORBIDDEN_PAYLOAD_FIELDS.has(key.toLowerCase())) throw new Error(`TASK_PAYLOAD_FIELD_FORBIDDEN:${key}`)
    assertPayloadValue(object[key], depth + 1)
  }
}

export function parseAgentHello(value: unknown): AgentHello {
  const hello = record(value, 'AGENT_HELLO_INVALID')
  assertKnownFields(hello, ['type', 'protocolVersion', 'deviceId', 'agentVersion', 'policyGeneration'],
    'AGENT_HELLO_FIELD_UNKNOWN')
  if (hello.type !== 'hello') throw new Error('AGENT_HELLO_TYPE_INVALID')
  if (hello.protocolVersion !== 1) throw new Error('AGENT_HELLO_PROTOCOL_UNSUPPORTED')
  const agentVersion = typeof hello.agentVersion === 'string' && hello.agentVersion.length <= MAX_VERSION_LENGTH &&
    VERSION_PATTERN.test(hello.agentVersion)
    ? hello.agentVersion
    : null
  if (!agentVersion) throw new Error('AGENT_HELLO_VERSION_INVALID')
  return {
    type: 'hello',
    protocolVersion: 1,
    deviceId: identifier(hello.deviceId, 'AGENT_HELLO_DEVICE_ID_INVALID'),
    agentVersion,
    policyGeneration: nonNegativeInteger(hello.policyGeneration, 'AGENT_HELLO_POLICY_GENERATION_INVALID'),
  }
}

export function parseControlMessage(value: unknown): ControlMessage {
  const message = record(value, 'CONTROL_MESSAGE_INVALID')
  const type = message.type
  if (typeof type !== 'string' || ![
    'policy_available', 'task_available', 'heartbeat', 'heartbeat_ack', 'certificate_rotation_required',
    'reconnect', 'server_notice',
  ].includes(type)) throw new Error('CONTROL_MESSAGE_TYPE_UNSUPPORTED')

  const common = {
    messageId: identifier(message.messageId, 'CONTROL_MESSAGE_ID_INVALID'),
    issuedAt: dateTime(message.issuedAt, 'CONTROL_MESSAGE_ISSUED_AT_INVALID'),
  }
  if (type === 'policy_available') {
    assertKnownFields(message, ['type', 'messageId', 'generation', 'issuedAt'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
    return { type, ...common, generation: positiveInteger(message.generation, 'CONTROL_MESSAGE_GENERATION_INVALID') }
  }
  if (type === 'task_available') {
    assertKnownFields(message, ['type', 'messageId', 'taskIds', 'issuedAt'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
    if (!Array.isArray(message.taskIds) || message.taskIds.length > MAX_TASK_IDS) {
      throw new Error('CONTROL_MESSAGE_TASK_IDS_INVALID')
    }
    return { type, ...common, taskIds: message.taskIds.map((id) => identifier(id, 'CONTROL_MESSAGE_TASK_ID_INVALID')) }
  }
  if (type === 'heartbeat') {
    assertKnownFields(message, ['type', 'messageId', 'issuedAt'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
    return { type, ...common }
  }
  if (type === 'heartbeat_ack') {
    assertKnownFields(message, ['type', 'messageId', 'issuedAt', 'serverTime'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
    return { type, ...common, serverTime: dateTime(message.serverTime, 'CONTROL_MESSAGE_SERVER_TIME_INVALID') }
  }
  if (type === 'certificate_rotation_required') {
    assertKnownFields(message, ['type', 'messageId', 'issuedAt'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
    return { type, ...common }
  }
  if (type === 'reconnect') {
    assertKnownFields(message, ['type', 'messageId', 'issuedAt', 'delaySeconds'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
    return { type, ...common, delaySeconds: positiveInteger(message.delaySeconds, 'CONTROL_MESSAGE_DELAY_INVALID', 3600) }
  }
  assertKnownFields(message, ['type', 'messageId', 'issuedAt', 'severity', 'text'], 'CONTROL_MESSAGE_FIELD_UNKNOWN')
  if (message.severity !== 'info' && message.severity !== 'warning') throw new Error('CONTROL_MESSAGE_SEVERITY_INVALID')
  if (typeof message.text !== 'string' || message.text.length < 1 || message.text.length > MAX_NOTICE_LENGTH) {
    throw new Error('CONTROL_MESSAGE_TEXT_INVALID')
  }
  return { type: 'server_notice', ...common, severity: message.severity, text: message.text }
}

export function parseRemoteTask(value: unknown): RemoteTaskEnvelope {
  const task = record(value, 'TASK_INVALID')
  assertKnownFields(task, [
    'taskId', 'tenantId', 'deviceId', 'type', 'issuedAt', 'expiresAt', 'nonce', 'requiredPolicyGeneration',
    'payload', 'signature',
  ], 'TASK_FIELD_UNKNOWN')
  if (typeof task.type !== 'string' || !(REMOTE_TASK_TYPES as readonly string[]).includes(task.type)) {
    throw new Error('TASK_TYPE_UNSUPPORTED')
  }
  const payload = parseRemoteTaskPayload(task.type as RemoteTaskType, task.payload)

  const issuedAt = dateTime(task.issuedAt, 'TASK_ISSUED_AT_INVALID')
  const expiresAt = dateTime(task.expiresAt, 'TASK_EXPIRES_AT_INVALID')
  if (Date.parse(expiresAt) <= Date.parse(issuedAt)) throw new Error('TASK_EXPIRY_INVALID')

  const signature = record(task.signature, 'TASK_SIGNATURE_INVALID')
  assertKnownFields(signature, ['algorithm', 'keyId', 'value'], 'TASK_SIGNATURE_FIELD_UNKNOWN')
  if (signature.algorithm !== 'ed25519' || typeof signature.value !== 'string' || signature.value.length < 8 ||
      signature.value.length > MAX_SIGNATURE_LENGTH || !BASE64_PATTERN.test(signature.value)) {
    throw new Error('TASK_SIGNATURE_INVALID')
  }
  return {
    taskId: identifier(task.taskId, 'TASK_ID_INVALID'),
    tenantId: identifier(task.tenantId, 'TASK_TENANT_ID_INVALID'),
    deviceId: identifier(task.deviceId, 'TASK_DEVICE_ID_INVALID'),
    type: task.type as RemoteTaskType,
    issuedAt,
    expiresAt,
    nonce: identifier(task.nonce, 'TASK_NONCE_INVALID'),
    requiredPolicyGeneration: nonNegativeInteger(task.requiredPolicyGeneration, 'TASK_POLICY_GENERATION_INVALID'),
    payload,
    signature: {
      algorithm: 'ed25519',
      keyId: identifier(signature.keyId, 'TASK_SIGNATURE_KEY_ID_INVALID'),
      value: signature.value,
    },
  }
}

export function parseRemoteTaskPayload(type: RemoteTaskType, value: unknown): Record<string, unknown> {
  if (!(REMOTE_TASK_TYPES as readonly string[]).includes(type)) throw new Error('TASK_TYPE_UNSUPPORTED')
  const payload = record(value, 'TASK_PAYLOAD_INVALID')
  assertPayloadValue(payload)
  if (Buffer.byteLength(JSON.stringify(payload), 'utf8') > MAX_PAYLOAD_BYTES) throw new Error('TASK_PAYLOAD_TOO_LARGE')
  return payload
}
