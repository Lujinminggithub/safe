import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import type { PolicyService } from '../policy/policy_service.ts'

export function registerAdminPolicyRoutes(app: FastifyInstance, auth: AdminAuthService, policies: PolicyService): void {
  app.post('/api/v1/policies/publish', async (request, reply) => {
    const session = await auth.requireRequestPermission(request, 'policy.publish')
    const published = await policies.publish(request.body, session.user.id)
    return reply.code(201).send(published)
  })

  app.post('/api/v1/policies/:policyId/rollback', async (
      request: FastifyRequest<{ Params: { policyId: string } }>, reply) => {
    const session = await auth.requireRequestPermission(request, 'policy.publish')
    const published = await policies.rollback(request.params.policyId, session.user.id)
    return reply.code(201).send(published)
  })
}
