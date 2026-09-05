import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { TaskRepository } from '../repositories/task_repository.ts'
import type { TaskSigner } from '../task/task_signer.ts'
import type { AgentDeviceResolver } from './agent_policy.ts'

export interface AgentTaskRouteOptions {
  tenantId?: string
  now?: () => Date
}

export function registerAgentTaskRoutes(app: FastifyInstance, tasks: TaskRepository, signer: TaskSigner,
    resolveDeviceId: AgentDeviceResolver, options: AgentTaskRouteOptions = {}): void {
  const now = options.now ?? (() => new Date())
  const tenantId = options.tenantId ?? 'tenant-local'
  app.get('/api/v1/agent/tasks', async (request: FastifyRequest<{ Querystring: { limit?: string } }>) => {
    const deviceId = await resolveDeviceId(request)
    const limit = request.query.limit === undefined ? 8 : Number(request.query.limit)
    if (!Number.isInteger(limit) || limit < 1 || limit > 32) throw new Error('TASK_LEASE_LIMIT_INVALID')
    const issuedAt = now()
    const leased = await tasks.lease(deviceId, limit, issuedAt.toISOString(),
      new Date(issuedAt.getTime() + 60_000).toISOString())
    return { tasks: leased.map((task) => signer.sign(task, { tenantId, issuedAt: issuedAt.toISOString() })) }
  })

  app.post('/api/v1/agent/tasks/:taskId/result', async (request: FastifyRequest<{
    Params: { taskId: string }
    Body: { taskId?: unknown; status?: unknown; result?: unknown; completedAt?: unknown }
  }>) => {
    const deviceId = await resolveDeviceId(request)
    const body = request.body ?? {}
    if (body.taskId !== request.params.taskId || (body.status !== 'succeeded' && body.status !== 'failed') ||
        body.result === null || typeof body.result !== 'object' || Array.isArray(body.result) ||
        typeof body.completedAt !== 'string' || !Number.isFinite(Date.parse(body.completedAt))) {
      throw new Error('TASK_RESULT_INVALID')
    }
    const status = await tasks.storeResult({
      taskId: request.params.taskId,
      deviceId,
      status: body.status,
      result: body.result as Record<string, unknown>,
      completedAt: new Date(body.completedAt).toISOString(),
    })
    return { status }
  })
}
