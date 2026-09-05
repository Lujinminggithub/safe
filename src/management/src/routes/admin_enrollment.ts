import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import type { EnrollmentService } from '../pki/enrollment.ts'

interface CreateTokenBody {
  expiresAt?: unknown
  deviceGroup?: unknown
}

export interface EnrollmentBootstrapOptions {
  managementUrl: string
  tenantId: string
  trustAnchorSha256: string
  signingKeys: Array<{ usage: 'policy' | 'task' | 'uninstall'; algorithm: 'ed25519'; keyId: string; publicKeyPem: string }>
}

export function registerAdminEnrollmentRoutes(app: FastifyInstance, auth: AdminAuthService,
    enrollment: EnrollmentService, bootstrap?: EnrollmentBootstrapOptions): void {
  app.post('/api/v1/enrollment-tokens', async (request: FastifyRequest<{ Body: CreateTokenBody }>, reply) => {
    await auth.requireRequestPermission(request, 'device.manage')
    return reply.code(410).send({ error: 'ENROLLMENT_FILE_DOWNLOAD_RETIRED' })
  })
}
