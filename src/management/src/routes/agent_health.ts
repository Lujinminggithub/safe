import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { DeviceRepository, DeviceState } from '../repositories/device_repository.ts'
import type { AgentDeviceResolver } from './agent_policy.ts'

const STATES = new Set<DeviceState>(['protected', 'protected_offline', 'attention', 'repair_required', 'maintenance'])

export function registerAgentHealthRoutes(app: FastifyInstance, devices: DeviceRepository,
    resolveDeviceId: AgentDeviceResolver): void {
  app.post('/api/v1/agent/health', async (request: FastifyRequest<{ Body: Record<string, unknown> }>, reply) => {
    const body = request.body ?? {}
    const deviceId = await resolveDeviceId(request)
    if (typeof body.name !== 'string' || body.name.length < 1 || body.name.length > 128 ||
        typeof body.agentVersion !== 'string' || !/^\d+\.\d+\.\d+(?:\.\d+)?$/u.test(body.agentVersion) ||
        typeof body.state !== 'string' || !STATES.has(body.state as DeviceState) ||
        !Number.isSafeInteger(body.policyGeneration) || Number(body.policyGeneration) < 0 ||
        typeof body.observedAt !== 'string' || !Number.isFinite(Date.parse(body.observedAt))) {
      throw new Error('AGENT_HEALTH_INVALID')
    }
    const payload = body.payload === undefined ? {} : body.payload
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload) ||
        Buffer.byteLength(JSON.stringify(payload), 'utf8') > 128 * 1024) throw new Error('AGENT_HEALTH_PAYLOAD_INVALID')
    await devices.upsertHealth({
      id: deviceId,
      name: body.name,
      agentVersion: body.agentVersion,
      state: body.state as DeviceState,
      policyGeneration: Number(body.policyGeneration),
      observedAt: new Date(body.observedAt).toISOString(),
      payload: payload as Record<string, unknown>,
    })
    return reply.code(204).send()
  })
}
