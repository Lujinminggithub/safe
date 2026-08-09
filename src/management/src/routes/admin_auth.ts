import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import '@fastify/cookie'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'

interface LoginBody {
  username?: unknown
  password?: unknown
  totp?: unknown
}

function errorStatus(error: unknown): number {
  const message = error instanceof Error ? error.message : ''
  if (message.startsWith('AUTH_CSRF_') || message.startsWith('AUTH_FORBIDDEN')) return 403
  if (message === 'AUTH_ACCOUNT_LOCKED') return 423
  if (message.startsWith('AUTH_SESSION_') || message === 'AUTH_INVALID_CREDENTIALS') return 401
  if (message === 'AUTH_LOGIN_INPUT_INVALID') return 400
  return 500
}

function errorCode(error: unknown): string {
  const message = error instanceof Error ? error.message : 'INTERNAL_ERROR'
  return /^[A-Z][A-Z0-9_]*(?::[A-Za-z0-9._-]+)?$/u.test(message) ? message.split(':', 1)[0]! : 'INTERNAL_ERROR'
}

export function registerAdminAuthRoutes(app: FastifyInstance, service: AdminAuthService): void {
  app.setErrorHandler((error, _request, reply) => {
    const status = errorStatus(error)
    void reply.code(status).send({ error: status === 500 ? 'INTERNAL_ERROR' : errorCode(error) })
  })

  app.post('/api/v1/auth/login', async (request: FastifyRequest<{ Body: LoginBody }>, reply: FastifyReply) => {
    const body = request.body ?? {}
    if (typeof body.username !== 'string' || typeof body.password !== 'string' || typeof body.totp !== 'string') {
      throw new Error('AUTH_LOGIN_INPUT_INVALID')
    }
    const result = await service.login({
      username: body.username,
      password: body.password,
      totp: body.totp,
      ipAddress: request.ip || null,
    })
    reply.setCookie(service.sessionCookieName, result.sessionToken, {
      path: '/',
      httpOnly: true,
      secure: service.secureCookies,
      sameSite: 'strict',
      expires: new Date(result.expiresAt),
    })
    return {
      user: result.user,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    }
  })

  app.get('/api/v1/auth/me', async (request) => {
    const session = await service.sessionFromRequest(request)
    return { user: session.user, expiresAt: session.expiresAt }
  })

  app.post('/api/v1/auth/logout', async (request, reply) => {
    await service.logout(request)
    reply.clearCookie(service.sessionCookieName, {
      path: '/',
      httpOnly: true,
      secure: service.secureCookies,
      sameSite: 'strict',
    })
    return reply.code(204).send()
  })
}
