import { createConnection, type Socket } from 'node:net'
import {
  BROKER_PIPE_PATH,
  BROKER_PROTOCOL_VERSION,
  BROKER_REQUEST_TIMEOUT_MS,
  type BrokerMethod,
  type BrokerRequest,
  type BrokerResponse,
} from './broker_protocol'
import { createBrokerRequestAuth, createImSessionAgentRequestAuth, loadBrokerAuthToken } from './broker_authorization'

let nextRequestId = 1

function requestBrokerInternal(
  method: BrokerMethod,
  params?: any,
  timeoutMs = BROKER_REQUEST_TIMEOUT_MS,
  authFactory?: (request: BrokerRequest) => BrokerRequest['auth'],
): Promise<any> {
  return new Promise((resolve, reject) => {
    const id = `${process.pid}-${Date.now()}-${nextRequestId++}`
    const request: BrokerRequest = { version: BROKER_PROTOCOL_VERSION, id, method, params }
    if (authFactory) request.auth = authFactory(request)
    else {
      const authToken = loadBrokerAuthToken()
      if (authToken) request.auth = createBrokerRequestAuth(request, authToken)
    }
    const totalTimeoutMs = Math.max(500, timeoutMs)
    const deadline = Date.now() + totalTimeoutMs
    let activeSocket: Socket | null = null
    let retryTimer: NodeJS.Timeout | null = null
    let settled = false

    const finish = (error?: Error, value?: any) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (retryTimer) clearTimeout(retryTimer)
      activeSocket?.destroy()
      activeSocket = null
      if (error) reject(error)
      else resolve(value)
    }
    const timer = setTimeout(
      () => finish(new Error(`SYSTEM_BROKER_TIMEOUT:${method}`)),
      totalTimeoutMs,
    )

    const connect = () => {
      if (settled) return
      const socket = createConnection(BROKER_PIPE_PATH)
      activeSocket = socket
      let responseBuffer = ''
      let connectionFailed = false

      socket.setEncoding('utf8')
      socket.once('connect', () => socket.write(`${JSON.stringify(request)}\n`))
      socket.on('data', (chunk) => {
        responseBuffer += chunk
        const newline = responseBuffer.indexOf('\n')
        if (newline < 0) return
        try {
          const response = JSON.parse(responseBuffer.slice(0, newline)) as BrokerResponse
          if (response.version !== BROKER_PROTOCOL_VERSION || response.id !== id) {
            finish(new Error('SYSTEM_BROKER_PROTOCOL_MISMATCH'))
          } else if (!response.success) {
            finish(new Error(response.error || 'SYSTEM_BROKER_REQUEST_FAILED'))
          } else {
            finish(undefined, response.result)
          }
        } catch (error: any) {
          finish(new Error(error?.message || 'SYSTEM_BROKER_INVALID_RESPONSE'))
        }
      })
      socket.once('error', (error: NodeJS.ErrnoException) => {
        connectionFailed = true
        socket.destroy()
        if (activeSocket === socket) activeSocket = null
        const retryable = ['ENOENT', 'ECONNREFUSED', 'EPIPE'].includes(error.code || '')
        if (retryable && Date.now() + 200 < deadline) {
          retryTimer = setTimeout(connect, 200)
          return
        }
        finish(new Error(`SYSTEM_BROKER_UNAVAILABLE:${error.message}`))
      })
      socket.once('end', () => {
        if (!connectionFailed) finish(new Error('SYSTEM_BROKER_CLOSED_WITHOUT_RESPONSE'))
      })
    }

    connect()
  })
}

export function requestBroker(method: BrokerMethod, params?: any,
    timeoutMs = BROKER_REQUEST_TIMEOUT_MS): Promise<any> {
  return requestBrokerInternal(method, params, timeoutMs)
}

export function requestImSessionBroker(method: Extract<BrokerMethod, `im.text.${string}` | 'endpoint.audit'>, params: any,
    session: { token: Buffer; sessionId: number; userSid: string }, timeoutMs = BROKER_REQUEST_TIMEOUT_MS): Promise<any> {
  return requestBrokerInternal(method, params, timeoutMs, request => createImSessionAgentRequestAuth(request,
    session.token, { sessionId: session.sessionId, userSid: session.userSid }))
}

export async function getBrokerHealth(): Promise<any> {
  return requestBroker('health', undefined, 2_000)
}
