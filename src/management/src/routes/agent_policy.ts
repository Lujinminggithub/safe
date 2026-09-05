import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { PolicyService } from '../policy/policy_service.ts'

export type AgentDeviceResolver = (request: FastifyRequest) => Promise<string>

export function registerAgentPolicyRoutes(app: FastifyInstance, service: PolicyService,
    resolveDeviceId: AgentDeviceResolver): void {
  app.get('/api/v1/agent/policy', async (request, reply) => {
    const deviceId = await resolveDeviceId(request)
    const current = await service.currentEnvelope(deviceId)
    reply.header('etag', current.etag)
    reply.header('cache-control', 'private, no-cache')
    if (request.headers['if-none-match'] === current.etag) return reply.code(304).send()
    return reply.send(current.envelope)
  })
}
