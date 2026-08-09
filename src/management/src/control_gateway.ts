import { randomUUID } from 'node:crypto'
import type { FastifyInstance } from 'fastify'
import '@fastify/websocket'
import type { WebSocket } from 'ws'
import { parseAgentHello, parseControlMessage } from './protocol.ts'
import type { NotificationBus } from './redis.ts'
import type { AgentDeviceResolver } from './routes/agent_policy.ts'

const MAX_MESSAGE_BYTES = 64 * 1024

export interface ControlGatewayOptions {
  now?: () => Date
  heartbeatMs?: number
}

function send(socket: WebSocket, value: unknown): void {
  if (socket.readyState === socket.OPEN) socket.send(JSON.stringify(value))
}

export function registerControlGateway(app: FastifyInstance, notifications: NotificationBus,
    resolveDeviceId: AgentDeviceResolver, options: ControlGatewayOptions = {}): void {
  const now = options.now ?? (() => new Date())
  const heartbeatMs = options.heartbeatMs ?? 30_000
  app.get('/api/v1/agent/control', { websocket: true }, (socket, request) => {
    let helloAccepted = false
    let authenticatedDeviceId = ''
    let unsubscribe: (() => Promise<void>) | null = null
    let lastMessageAt = Date.now()
    const heartbeat = setInterval(() => {
      if (Date.now() - lastMessageAt > heartbeatMs * 3) return socket.close(1008, 'heartbeat timeout')
      send(socket, { type: 'heartbeat', messageId: randomUUID(), issuedAt: now().toISOString() })
    }, heartbeatMs)

    const identityReady = resolveDeviceId(request).then(async (deviceId) => {
      authenticatedDeviceId = deviceId
      try {
        unsubscribe = await notifications.subscribeDevice(deviceId, (message) => send(socket, message))
      } catch {
        unsubscribe = null
      }
      return deviceId
    })
    void identityReady.catch(() => socket.close(1008, 'mTLS required'))

    socket.on('message', async (raw) => {
      const encoded = typeof raw === 'string' ? raw
        : Array.isArray(raw) ? Buffer.concat(raw).toString('utf8')
          : Buffer.from(raw as ArrayBuffer).toString('utf8')
      const bytes = Buffer.byteLength(encoded, 'utf8')
      if (bytes > MAX_MESSAGE_BYTES) return socket.close(1009, 'message too large')
      let value: unknown
      try {
        await identityReady
        value = JSON.parse(encoded)
        lastMessageAt = Date.now()
        if (!helloAccepted) {
          const hello = parseAgentHello(value)
          if (!authenticatedDeviceId || hello.deviceId !== authenticatedDeviceId) throw new Error('AGENT_HELLO_IDENTITY_MISMATCH')
          helloAccepted = true
          return
        }
        const message = parseControlMessage(value)
        if (message.type !== 'heartbeat') throw new Error('CONTROL_CLIENT_MESSAGE_UNSUPPORTED')
        send(socket, { type: 'heartbeat_ack', messageId: message.messageId, issuedAt: now().toISOString(),
          serverTime: now().toISOString() })
      } catch {
        socket.close(1008, 'invalid control message')
      }
    })
    socket.on('close', () => {
      clearInterval(heartbeat)
      if (unsubscribe) void unsubscribe()
    })
  })
}
