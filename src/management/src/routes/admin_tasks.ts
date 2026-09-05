import { randomUUID } from 'node:crypto'
import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import { parseRemoteTaskPayload, REMOTE_TASK_TYPES, type RemoteTaskType } from '../protocol.ts'
import type { NotificationBus } from '../redis.ts'
import type { TaskRepository } from '../repositories/task_repository.ts'

const PERMISSION: Record<RemoteTaskType, Parameters<AdminAuthService['requireRequestPermission']>[1]> = {
  policy_refresh: 'settings.manage',
  quick_scan: 'task.quick_scan',
  full_scan: 'task.full_scan',
  signature_update: 'task.signature_update',
  diagnostics: 'task.diagnostics',
  file_quarantine: 'task.file_quarantine',
  file_restore: 'task.file_restore',
  process_terminate: 'task.process_terminate',
  network_isolate: 'task.network_isolate',
  network_release: 'task.network_release',
  client_repair: 'task.client_repair',
  client_upgrade: 'task.client_upgrade',
}

interface TaskBody {
  deviceId?: unknown
  type?: unknown
  payload?: unknown
  idempotencyKey?: unknown
  expiresAt?: unknown
}

export function registerAdminTaskRoutes(app: FastifyInstance, auth: AdminAuthService, tasks: TaskRepository,
    notifications: NotificationBus): void {
  app.post('/api/v1/tasks', async (request: FastifyRequest<{ Body: TaskBody }>, reply) => {
    const body = request.body ?? {}
    if (typeof body.type !== 'string' || !(REMOTE_TASK_TYPES as readonly string[]).includes(body.type) ||
        typeof body.deviceId !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/u.test(body.deviceId) ||
        typeof body.idempotencyKey !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/u.test(body.idempotencyKey) ||
        typeof body.expiresAt !== 'string' || !Number.isFinite(Date.parse(body.expiresAt)) ||
        Date.parse(body.expiresAt) <= Date.now()) throw new Error('TASK_REQUEST_INVALID')
    const type = body.type as RemoteTaskType
    const session = await auth.requireRequestPermission(request, PERMISSION[type])
    const payload = parseRemoteTaskPayload(type, body.payload)
    const created = await tasks.create({ deviceId: body.deviceId, type, payload,
      idempotencyKey: body.idempotencyKey, expiresAt: new Date(body.expiresAt).toISOString(), actorId: session.user.id })
    try {
      await notifications.publishDevice(body.deviceId, {
        type: 'task_available', messageId: randomUUID(), taskIds: [created.id], issuedAt: new Date().toISOString(),
      })
    } catch {
      // Redis/WebSocket is advisory; Agent HTTPS polling remains authoritative.
    }
    return reply.code(created.created ? 201 : 200).send(created)
  })
}
