import Fastify, { type FastifyInstance } from 'fastify'
import cookie from '@fastify/cookie'
import multipart from '@fastify/multipart'
import websocket from '@fastify/websocket'
import type { Pool } from 'pg'
import type { AdminAuthService } from './auth/admin_auth_service.ts'
import { registerControlGateway } from './control_gateway.ts'
import { registerManagementErrorHandler } from './error_handler.ts'
import type { EnrollmentService } from './pki/enrollment.ts'
import type { ClientReleaseStore } from './client_release/client_release_store.ts'
import type { SimplePackageService } from './client_release/simple_package_service.ts'
import type { PolicyService } from './policy/policy_service.ts'
import type { NotificationBus } from './redis.ts'
import type { DeviceRepository } from './repositories/device_repository.ts'
import type { TaskRepository } from './repositories/task_repository.ts'
import { registerAdminAuthRoutes } from './routes/admin_auth.ts'
import { registerAdminEnrollmentRoutes } from './routes/admin_enrollment.ts'
import type { EnrollmentBootstrapOptions } from './routes/admin_enrollment.ts'
import { registerSimplePackageRoutes, type SimplePackageRouteOptions } from './routes/simple_packages.ts'
import { registerAdminPolicyRoutes } from './routes/admin_policies.ts'
import { registerAdminTaskRoutes } from './routes/admin_tasks.ts'
import { registerAdminUninstallRoutes } from './routes/admin_uninstall.ts'
import { registerAdminQueryRoutes } from './routes/admin_queries.ts'
import { registerAgentEnrollmentRoutes } from './routes/agent_enrollment.ts'
import { registerAgentEventRoutes } from './routes/agent_events.ts'
import { registerAgentHealthRoutes } from './routes/agent_health.ts'
import { registerAgentPolicyRoutes, type AgentDeviceResolver } from './routes/agent_policy.ts'
import { registerAgentTaskRoutes } from './routes/agent_tasks.ts'
import { registerAgentUninstallRoutes } from './routes/agent_uninstall.ts'
import type { TaskSigner } from './task/task_signer.ts'
import type { UninstallAuthorizationService } from './uninstall/uninstall_authorization_service.ts'

type AnyFastifyInstance = FastifyInstance<any, any, any, any, any>

export interface ReadinessProbe {
  database(): Promise<void>
  signingReady(): boolean
  redisState(): 'ready' | 'degraded' | 'disabled'
  auditOutboxState?(): Promise<{ state: 'ready' | 'degraded'; pendingCount: number; oldestAgeMs: number;
    maximumAttempts: number; lastError: string | null }>
  releaseStorage?(): Promise<void>
}

export interface ManagementAppDependencies {
  pool: Pool
  auth: AdminAuthService
  enrollment: EnrollmentService
  policies: PolicyService
  devices: DeviceRepository
  tasks: TaskRepository
  taskSigner: TaskSigner
  uninstallAuthorizations: UninstallAuthorizationService
  notifications: NotificationBus
  resolveDeviceId: AgentDeviceResolver
  readiness: ReadinessProbe
  tenantId: string
  enrollmentBootstrap?: EnrollmentBootstrapOptions
  clientPackages?: { service: SimplePackageService; store: ClientReleaseStore; options: SimplePackageRouteOptions }
}

export function registerHealthRoutes(app: FastifyInstance, probe: ReadinessProbe): void {
  app.get('/healthz', async () => ({ status: 'alive' }))
  app.get('/readyz', async (_request, reply) => {
    try {
      await probe.database()
      if (!probe.signingReady()) throw new Error('SIGNING_NOT_READY')
      await probe.releaseStorage?.()
      const auditOutbox = await probe.auditOutboxState?.()
      return { status: 'ready', redis: probe.redisState(), ...(auditOutbox ? { auditOutbox } : {}) }
    } catch {
      return reply.code(503).send({ status: 'not_ready' })
    }
  })
}

export async function assembleManagementApp(app: AnyFastifyInstance,
    dependencies: ManagementAppDependencies): Promise<AnyFastifyInstance> {
  registerManagementErrorHandler(app)
  await app.register(cookie)
  await app.register(multipart, { limits: { files: 1, fileSize: 1024 * 1024 * 1024,
    fields: 0, parts: 1, headerPairs: 32 } })
  await app.register(websocket, { options: { maxPayload: 64 * 1024 } })
  registerHealthRoutes(app, dependencies.readiness)
  registerAdminAuthRoutes(app, dependencies.auth)
  registerAdminEnrollmentRoutes(app, dependencies.auth, dependencies.enrollment, dependencies.enrollmentBootstrap)
  if (dependencies.clientPackages) registerSimplePackageRoutes(app, dependencies.auth,
    dependencies.clientPackages.service, dependencies.clientPackages.store, dependencies.clientPackages.options)
  registerAdminPolicyRoutes(app, dependencies.auth, dependencies.policies)
  registerAdminTaskRoutes(app, dependencies.auth, dependencies.tasks, dependencies.notifications)
  registerAdminUninstallRoutes(app, dependencies.auth, dependencies.uninstallAuthorizations)
  registerAdminQueryRoutes(app, dependencies.auth, dependencies.pool)
  registerAgentEnrollmentRoutes(app, dependencies.enrollment)
  registerAgentPolicyRoutes(app, dependencies.policies, dependencies.resolveDeviceId)
  registerAgentHealthRoutes(app, dependencies.devices, dependencies.resolveDeviceId)
  registerAgentEventRoutes(app, dependencies.pool, dependencies.resolveDeviceId)
  registerAgentTaskRoutes(app, dependencies.tasks, dependencies.taskSigner, dependencies.resolveDeviceId,
    { tenantId: dependencies.tenantId })
  registerAgentUninstallRoutes(app, dependencies.uninstallAuthorizations, dependencies.resolveDeviceId)
  registerControlGateway(app, dependencies.notifications, dependencies.resolveDeviceId)
  return app
}

export async function buildManagementApp(dependencies: ManagementAppDependencies): Promise<FastifyInstance> {
  return assembleManagementApp(Fastify({ logger: false, bodyLimit: 1024 * 1024 }), dependencies)
}
