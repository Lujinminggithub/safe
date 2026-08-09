import assert from 'node:assert/strict'
import test from 'node:test'

import {
  REMOTE_TASK_TYPES,
  parseAgentHello,
  parseControlMessage,
  parseRemoteTask,
} from '../src/protocol.ts'

function validTask(overrides = {}) {
  return {
    taskId: 'task-1',
    tenantId: 'default',
    deviceId: 'device-1',
    type: 'quick_scan',
    issuedAt: '2026-08-09T10:00:00.000Z',
    expiresAt: '2026-08-09T10:05:00.000Z',
    nonce: 'nonce-1',
    requiredPolicyGeneration: 7,
    payload: {},
    signature: {
      algorithm: 'ed25519',
      keyId: 'task-key-1',
      value: 'c2lnbmF0dXJl',
    },
    ...overrides,
  }
}

test('accepts a bounded Agent hello', () => {
  assert.deepEqual(parseAgentHello({
    type: 'hello',
    protocolVersion: 1,
    deviceId: 'device-1',
    agentVersion: '1.0.0.1',
    policyGeneration: 7,
  }), {
    type: 'hello',
    protocolVersion: 1,
    deviceId: 'device-1',
    agentVersion: '1.0.0.1',
    policyGeneration: 7,
  })
})

test('rejects unknown and oversized hello fields', () => {
  assert.throws(() => parseAgentHello({
    type: 'hello',
    protocolVersion: 1,
    deviceId: 'device-1',
    agentVersion: '1.0.0.1',
    policyGeneration: 7,
    command: 'cmd.exe',
  }), /AGENT_HELLO_FIELD_UNKNOWN/)
  assert.throws(() => parseAgentHello({
    type: 'hello',
    protocolVersion: 1,
    deviceId: 'x'.repeat(129),
    agentVersion: '1.0.0.1',
    policyGeneration: 7,
  }), /AGENT_HELLO_DEVICE_ID_INVALID/)
})

test('allows only bounded control notifications', () => {
  assert.deepEqual(parseControlMessage({
    type: 'policy_available',
    messageId: 'message-1',
    generation: 8,
    issuedAt: '2026-08-09T10:00:00.000Z',
  }).type, 'policy_available')
  assert.throws(() => parseControlMessage({ type: 'command', command: 'powershell.exe' }), /CONTROL_MESSAGE_TYPE_UNSUPPORTED/)
})

test('exposes the approved task types and rejects arbitrary command tasks', () => {
  assert.deepEqual([...REMOTE_TASK_TYPES], [
    'policy_refresh', 'quick_scan', 'full_scan', 'signature_update', 'diagnostics',
    'file_quarantine', 'file_restore', 'process_terminate', 'network_isolate',
    'network_release', 'client_repair', 'client_upgrade',
  ])
  assert.equal(parseRemoteTask(validTask()).type, 'quick_scan')
  assert.throws(() => parseRemoteTask(validTask({
    type: 'command',
    payload: { command: 'cmd.exe /c whoami' },
  })), /TASK_TYPE_UNSUPPORTED/)
})

test('rejects command-like fields inside an approved task payload', () => {
  assert.throws(() => parseRemoteTask(validTask({
    payload: { script: 'Write-Host unsafe' },
  })), /TASK_PAYLOAD_FIELD_FORBIDDEN/)
})

test('rejects malformed task scope and signature bounds', () => {
  assert.throws(() => parseRemoteTask(validTask({ requiredPolicyGeneration: -1 })), /TASK_POLICY_GENERATION_INVALID/)
  assert.throws(() => parseRemoteTask(validTask({ signature: { algorithm: 'none', keyId: 'k', value: 'x' } })), /TASK_SIGNATURE_INVALID/)
})
