import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { UninstallAuthorizationService } from '../uninstall/uninstall_authorization_service.ts'
import type { AgentDeviceResolver } from './agent_policy.ts'

interface RedeemBody {
  installationId?: unknown
  code?: unknown
}

export function registerAgentUninstallRoutes(app: FastifyInstance,
    service: Pick<UninstallAuthorizationService, 'redeem'>, resolveDeviceId: AgentDeviceResolver): void {
  app.post('/api/v1/agent/uninstall-authorizations/redeem', async (request: FastifyRequest<{ Body: RedeemBody }>) => {
    const deviceId = await resolveDeviceId(request)
    const body = request.body ?? {}
    if (Object.keys(body).some((key) => key !== 'installationId' && key !== 'code') ||
        typeof body.installationId !== 'string' || typeof body.code !== 'string') {
      throw new Error('UNINSTALL_AUTHORIZATION_REQUEST_INVALID')
    }
    return service.redeem({
      deviceId,
      installationId: body.installationId,
      code: body.code,
      ipAddress: request.ip,
    })
  })
}
