import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import '@fastify/cookie'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'

interface LoginBody {
  username?: unknown
  password?: unknown
  totp?: unknown
}

export function registerAdminAuthRoutes(app: FastifyInstance, service: AdminAuthService): void {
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
    const refreshed = await service.refreshSession(request)
    return { user: refreshed.session.user, expiresAt: refreshed.session.expiresAt, csrfToken: refreshed.csrfToken }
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
