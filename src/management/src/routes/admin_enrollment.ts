import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import type { EnrollmentService } from '../pki/enrollment.ts'

interface CreateTokenBody {
  expiresAt?: unknown
  deviceGroup?: unknown
}

export function registerAdminEnrollmentRoutes(app: FastifyInstance, auth: AdminAuthService,
    enrollment: EnrollmentService): void {
  app.post('/api/v1/enrollment-tokens', async (request: FastifyRequest<{ Body: CreateTokenBody }>, reply) => {
    const session = await auth.requireRequestPermission(request, 'device.manage')
    const body = request.body ?? {}
    if (typeof body.expiresAt !== 'string' ||
        (body.deviceGroup !== undefined && body.deviceGroup !== null && typeof body.deviceGroup !== 'string')) {
      throw new Error('ENROLLMENT_TOKEN_REQUEST_INVALID')
    }
    const created = await enrollment.createToken({
      expiresAt: body.expiresAt,
      actorId: session.user.id,
      ...(body.deviceGroup === undefined ? {} : { deviceGroup: body.deviceGroup as string | null }),
    })
    return reply.code(201).send(created)
  })
}
