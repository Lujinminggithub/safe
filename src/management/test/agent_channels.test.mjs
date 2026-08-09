import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import Fastify from 'fastify'
import websocketPlugin from '@fastify/websocket'
import { newDb } from 'pg-mem'
import WebSocket from 'ws'

import { runMigrations } from '../src/database.ts'
import { DeviceRepository } from '../src/repositories/device_repository.ts'
import { TaskRepository } from '../src/repositories/task_repository.ts'
import { registerAgentEventRoutes } from '../src/routes/agent_events.ts'
import { registerAgentHealthRoutes } from '../src/routes/agent_health.ts'
import { registerAgentTaskRoutes } from '../src/routes/agent_tasks.ts'
import { TaskSigner } from '../src/task/task_signer.ts'
import { InMemoryNotificationBus } from '../src/redis.ts'
import { registerControlGateway } from '../src/control_gateway.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')
const now = new Date('2026-08-10T01:00:00.000Z')

async function fixture() {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const devices = new DeviceRepository(pool)
  await devices.upsertHealth({ id: 'device-agent', name: 'WIN-AGENT', agentVersion: '1.0.0.1', state: 'protected',
    policyGeneration: 4, observedAt: now.toISOString() })
  const tasks = new TaskRepository(pool)
  const signer = await TaskSigner.generate('task-key-test')
  const app = Fastify()
  const identity = async () => 'device-agent'
  registerAgentHealthRoutes(app, devices, identity)
  registerAgentEventRoutes(app, pool, identity)
  registerAgentTaskRoutes(app, tasks, signer, identity, { now: () => new Date(now) })
  return { pool, devices, tasks, signer, app }
}

test('health updates the authenticated device and rejects identity selection in payload', async () => {
  const { pool, devices, app } = await fixture()
  const response = await app.inject({ method: 'POST', url: '/api/v1/agent/health', payload: {
    deviceId: 'attacker-device', name: 'WIN-UPDATED', agentVersion: '1.0.0.2', state: 'attention',
    policyGeneration: 5, observedAt: '2026-08-10T01:00:01.000Z', payload: { driver: 'degraded' },
  } })
  assert.equal(response.statusCode, 204)
  assert.equal((await devices.findById('device-agent'))?.policyGeneration, 5)
  assert.equal(await devices.findById('attacker-device'), null)
  await app.close()
  await pool.end()
})

test('duplicate event batches are acknowledged once and preserve a contiguous cursor', async () => {
  const { pool, app } = await fixture()
  const batch = { events: [
    { sequence: 1, eventType: 'malware.detected', severity: 'high', occurredAt: now.toISOString(), summary: { engine: 'defender' } },
    { sequence: 2, eventType: 'response.quarantined', severity: 'medium', occurredAt: now.toISOString(), summary: { outcome: 'success' } },
  ] }
  const first = await app.inject({ method: 'POST', url: '/api/v1/agent/events', payload: batch })
  const duplicate = await app.inject({ method: 'POST', url: '/api/v1/agent/events', payload: batch })
  assert.deepEqual(first.json(), { accepted: 2, acknowledgedThrough: 2 })
  assert.deepEqual(duplicate.json(), { accepted: 0, acknowledgedThrough: 2 })
  await app.close()
  await pool.end()
})

test('task leases are signed and task results are idempotent', async () => {
  const { pool, tasks, signer, app } = await fixture()
  const created = await tasks.create({ deviceId: 'device-agent', type: 'quick_scan', payload: { scope: 'recommended' },
    idempotencyKey: 'quick-device-agent-1', expiresAt: '2026-08-10T02:00:00.000Z', actorId: null })
  const pull = await app.inject({ method: 'GET', url: '/api/v1/agent/tasks?limit=4' })
  assert.equal(pull.statusCode, 200, pull.body)
  assert.equal(pull.json().tasks.length, 1)
  assert.equal(pull.json().tasks[0].taskId, created.id)
  assert.equal(await signer.verify(pull.json().tasks[0]), true)
  const result = { taskId: created.id, status: 'succeeded', result: { checkedItems: 42 }, completedAt: '2026-08-10T01:01:00.000Z' }
  const first = await app.inject({ method: 'POST', url: `/api/v1/agent/tasks/${created.id}/result`, payload: result })
  const duplicate = await app.inject({ method: 'POST', url: `/api/v1/agent/tasks/${created.id}/result`, payload: result })
  assert.deepEqual(first.json(), { status: 'stored' })
  assert.deepEqual(duplicate.json(), { status: 'duplicate' })
  const repull = await app.inject({ method: 'GET', url: '/api/v1/agent/tasks?limit=4' })
  assert.equal(repull.json().tasks.length, 0)
  await app.close()
  await pool.end()
})

function nextMessage(socket) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WEBSOCKET_TEST_TIMEOUT')), 2_000)
    socket.once('message', (raw) => {
      clearTimeout(timer)
      resolve(JSON.parse(raw.toString()))
    })
  })
}

test('WebSocket carries notifications but accepts only hello and heartbeat from Agent', async () => {
  const app = Fastify()
  await app.register(websocketPlugin, { options: { maxPayload: 64 * 1024 } })
  const bus = new InMemoryNotificationBus()
  registerControlGateway(app, bus, async () => 'device-agent', { now: () => new Date(now), heartbeatMs: 60_000 })
  const address = await app.listen({ host: '127.0.0.1', port: 0 })
  const socket = new WebSocket(address.replace('http:', 'ws:') + '/api/v1/agent/control')
  await new Promise((resolve, reject) => { socket.once('open', resolve); socket.once('error', reject) })
  socket.send(JSON.stringify({ type: 'hello', protocolVersion: 1, deviceId: 'device-agent',
    agentVersion: '1.0.0.1', policyGeneration: 4 }))
  socket.send(JSON.stringify({ type: 'heartbeat', messageId: 'heartbeat-1', issuedAt: now.toISOString() }))
  assert.equal((await nextMessage(socket)).type, 'heartbeat_ack')
  const notification = nextMessage(socket)
  await bus.publishDevice('device-agent', { type: 'task_available', messageId: 'notify-1',
    taskIds: ['task-1'], issuedAt: now.toISOString() })
  assert.equal((await notification).type, 'task_available')
  socket.close()
  await app.close()
  await bus.close()
})
