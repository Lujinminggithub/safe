import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify'
import '@fastify/cookie'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'

interface LoginBody {
  username?: unknown
  password?: unknown
  totp?: unknown
}

interface PasswordBody {
  currentPassword?: unknown
  newPassword?: unknown
}

interface TotpConfirmBody {
  token?: unknown
}

export function registerAdminAuthRoutes(app: FastifyInstance, service: AdminAuthService): void {
  app.post('/api/v1/auth/login', async (request: FastifyRequest<{ Body: LoginBody }>, reply: FastifyReply) => {
    const body = request.body ?? {}
    if (typeof body.username !== 'string' || typeof body.password !== 'string' ||
        (body.totp !== undefined && typeof body.totp !== 'string')) {
      throw new Error('AUTH_LOGIN_INPUT_INVALID')
    }
    const result = await service.login({
      username: body.username,
      password: body.password,
      ipAddress: request.ip || null,
      ...(typeof body.totp === 'string' ? { totp: body.totp } : {}),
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
      bootstrap: result.bootstrap,
      csrfToken: result.csrfToken,
      expiresAt: result.expiresAt,
    }
  })

  app.get('/api/v1/auth/me', async (request) => {
    const refreshed = await service.refreshSession(request)
    return { user: refreshed.session.user, bootstrap: refreshed.session.bootstrap,
      expiresAt: refreshed.session.expiresAt, csrfToken: refreshed.csrfToken }
  })

  app.get('/api/v1/auth/bootstrap/status', async (request) => {
    const session = await service.requireBootstrapSession(request)
    return { bootstrap: session.bootstrap }
  })

  app.post('/api/v1/auth/bootstrap/password',
    async (request: FastifyRequest<{ Body: PasswordBody }>) => {
      const body = request.body ?? {}
      if (typeof body.currentPassword !== 'string' || typeof body.newPassword !== 'string') {
        throw new Error('AUTH_BOOTSTRAP_PASSWORD_INPUT_INVALID')
      }
      const bootstrap = await service.changeBootstrapPassword(request, {
        currentPassword: body.currentPassword,
        newPassword: body.newPassword,
      })
      return { bootstrap }
    })

  app.post('/api/v1/auth/bootstrap/totp/start', async (request) => service.startTotpEnrollment(request))

  app.post('/api/v1/auth/bootstrap/totp/confirm',
    async (request: FastifyRequest<{ Body: TotpConfirmBody }>, reply) => {
      const body = request.body ?? {}
      if (typeof body.token !== 'string' || !/^\d{6}$/u.test(body.token)) {
        throw new Error('AUTH_TOTP_INPUT_INVALID')
      }
      await service.confirmTotpEnrollment(request, body.token)
      return reply.code(204).send()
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
