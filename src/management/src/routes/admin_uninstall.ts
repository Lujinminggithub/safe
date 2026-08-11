import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import type { UninstallAuthorizationService } from '../uninstall/uninstall_authorization_service.ts'

interface IssueBody {
  installationId?: unknown
  reason?: unknown
}

export function registerAdminUninstallRoutes(app: FastifyInstance, auth: AdminAuthService,
    service: Pick<UninstallAuthorizationService, 'issue'>): void {
  app.post('/api/v1/devices/:deviceId/uninstall-authorizations', async (request: FastifyRequest<{
    Params: { deviceId: string }
    Body: IssueBody
  }>, reply) => {
    const session = await auth.requireRequestPermission(request, 'uninstall.authorize')
    const body = request.body ?? {}
    if (Object.keys(body).some((key) => key !== 'installationId' && key !== 'reason') ||
        typeof body.installationId !== 'string' || typeof body.reason !== 'string') {
      throw new Error('UNINSTALL_AUTHORIZATION_REQUEST_INVALID')
    }
    const issued = await service.issue({
      deviceId: request.params.deviceId,
      installationId: body.installationId,
      reason: body.reason,
      actorId: session.user.id,
      ipAddress: request.ip,
    })
    return reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache').code(201).send(issued)
  })
}
