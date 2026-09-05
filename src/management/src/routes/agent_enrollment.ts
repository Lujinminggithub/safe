import type { TLSSocket } from 'node:tls'
import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { EnrollmentService } from '../pki/enrollment.ts'

interface EnrollBody {
  deviceId?: unknown
  csrPem?: unknown
  installationId?: unknown
  deviceName?: unknown
  agentVersion?: unknown
  publicKeySha256?: unknown
}

interface RotateBody {
  deviceId?: unknown
  csrPem?: unknown
  installId?: unknown
}

function strings(body: object, names: readonly string[]): Record<string, string> {
  const source = body as Record<string, unknown>
  if (Object.keys(source).length !== names.length || Object.keys(source).some((name) => !names.includes(name))) {
    throw new Error('AGENT_REQUEST_INVALID')
  }
  const result: Record<string, string> = {}
  for (const name of names) {
    const value = source[name]
    if (typeof value !== 'string') throw new Error('AGENT_REQUEST_INVALID')
    result[String(name)] = value
  }
  return result
}

function peerFingerprint(request: FastifyRequest): string {
  const socket = request.raw.socket as TLSSocket
  if (typeof socket.getPeerCertificate !== 'function') throw new Error('AGENT_MTLS_REQUIRED')
  const certificate = socket.getPeerCertificate()
  const fingerprint = certificate?.fingerprint256?.replaceAll(':', '').toLowerCase()
  if (!fingerprint || !/^[a-f0-9]{64}$/u.test(fingerprint)) throw new Error('AGENT_MTLS_REQUIRED')
  return fingerprint
}

export function registerAgentEnrollmentRoutes(app: FastifyInstance, service: EnrollmentService): void {
  app.post('/api/v1/agent/enroll', async (request: FastifyRequest<{ Body: EnrollBody }>, reply) => {
    const values = strings(request.body ?? {}, [
      'deviceId', 'csrPem', 'installationId', 'deviceName', 'agentVersion', 'publicKeySha256',
    ])
    const result = await service.enrollDirect({
      deviceId: values.deviceId!,
      csrPem: values.csrPem!,
      installationId: values.installationId!,
      deviceName: values.deviceName!,
      agentVersion: values.agentVersion!,
      publicKeySha256: values.publicKeySha256!,
      sourceIp: request.ip,
    })
    return reply.code(201).send(result)
  })

  app.post('/api/v1/agent/certificates/rotate', async (request: FastifyRequest<{ Body: RotateBody }>, reply) => {
    const values = strings(request.body ?? {}, ['deviceId', 'csrPem', 'installId'])
    const result = await service.rotate({
      deviceId: values.deviceId!,
      currentFingerprintSha256: peerFingerprint(request),
      csrPem: values.csrPem!,
      installId: values.installId!,
    })
    return reply.code(201).send(result)
  })

  app.post('/api/v1/agent/certificates/activate', async (request: FastifyRequest<{ Body: { deviceId?: unknown } }>, reply) => {
    const values = strings(request.body ?? {}, ['deviceId'])
    const fingerprint = peerFingerprint(request)
    await service.activateRotation(values.deviceId!, fingerprint)
    return reply.code(204).send()
  })
}
