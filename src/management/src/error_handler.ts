import type { FastifyInstance } from 'fastify'

function errorStatus(message: string): number {
  if (message === 'AUTH_BOOTSTRAP_REQUIRED') return 428
  if (message === 'AUTH_CURRENT_PASSWORD_INVALID') return 401
  if (message === 'AUTH_TOTP_INVALID') return 401
  if (message === 'AUTH_BOOTSTRAP_SEQUENCE_INVALID' || message === 'AUTH_BOOTSTRAP_NOT_REQUIRED' ||
      message === 'AUTH_TOTP_ENROLLMENT_NOT_STARTED') return 409
  if (message.startsWith('AUTH_CSRF_') || message.startsWith('AUTH_FORBIDDEN')) return 403
  if (message === 'AUTH_ACCOUNT_LOCKED') return 423
  if (message === 'UNINSTALL_AUTHORIZATION_LOCKED') return 423
  if (message === 'UNINSTALL_AUTHORIZATION_REJECTED') return 401
  if (message === 'UNINSTALL_INSTALLATION_MISMATCH') return 409
  if (message.startsWith('AUTH_SESSION_') || message === 'AUTH_INVALID_CREDENTIALS' ||
      message.startsWith('AGENT_MTLS_') || message.startsWith('AGENT_CERTIFICATE_')) return 401
  if (message.endsWith('_NOT_FOUND') || message === 'POLICY_NOT_PUBLISHED') return 404
  if (message.includes('CONFLICT') || message.includes('UNAVAILABLE') || message.includes('IMMUTABLE')) return 409
  if (/(_INVALID|_REQUIRED|_UNSUPPORTED|_TOO_LARGE|_EXCEEDED)(?::|$)/u.test(message)) return 400
  return 500
}

function errorCode(message: string): string {
  return /^[A-Z][A-Z0-9_]*(?::[A-Za-z0-9._-]+)?$/u.test(message) ? message.split(':', 1)[0]! : 'INTERNAL_ERROR'
}

export function registerManagementErrorHandler(app: FastifyInstance): void {
  app.setErrorHandler((error, _request, reply) => {
    const message = error instanceof Error ? error.message : 'INTERNAL_ERROR'
    const status = errorStatus(message)
    void reply.code(status).send({ error: status === 500 ? 'INTERNAL_ERROR' : errorCode(message) })
  })
}
