import type { FastifyInstance } from 'fastify'

const PUBLIC_RELEASE_BAD_REQUEST = new Set([
  'AUTHENTICODE_LEAF_HASH_MISMATCH', 'AUTHENTICODE_NESTED_SIGNATURE_INVALID',
  'AUTHENTICODE_OUTPUT_LIMIT', 'AUTHENTICODE_SIGNER_COUNT_INVALID', 'AUTHENTICODE_TIMEOUT',
  'AUTHENTICODE_VERIFY_FAILED', 'RELEASE_BASENAME_MISMATCH', 'RELEASE_FILENAME_INVALID',
  'RELEASE_HASH_MISMATCH', 'RELEASE_ID_INVALID', 'RELEASE_SIGNATURE_INVALID', 'RELEASE_UPLOAD_INVALID',
  'RELEASE_UPLOAD_PARTS_INVALID', 'RELEASE_VERSION_INVALID', 'SIDECAR_DUPLICATE_KEY', 'SIDECAR_EXPIRED',
  'SIDECAR_FIELDS_INVALID', 'SIDECAR_INSTALLER_HASH_MISMATCH', 'SIDECAR_INVALID', 'SIDECAR_JSON_INVALID',
  'SIDECAR_NON_CANONICAL', 'SIDECAR_SIGNATURE_INVALID', 'SIDECAR_SIGNING_KEY_UNKNOWN', 'SIDECAR_TOO_LARGE',
  'SIDECAR_VALIDITY_INVALID', 'SIDECAR_VERSION_MISMATCH',
])

function errorStatus(message: string): number {
  if (message === 'CLIENT_RELEASE_STORAGE_LOW') return 503
  if (message === 'RELEASE_UPLOAD_TOO_LARGE' || message === 'CLIENT_PACKAGE_UPLOAD_TOO_LARGE' ||
      message.startsWith('FST_REQ_FILE_TOO_LARGE') ||
      message.startsWith('FST_ERR_CTP_BODY_TOO_LARGE')) return 413
  if (message === 'AUTH_TOTP_DISABLED') return 410
  if (message === 'ENROLLMENT_FILE_DOWNLOAD_RETIRED') return 410
  if (message === 'ENROLLMENT_TOKEN_EXPIRED' || message === 'ENROLLMENT_TOKEN_REVOKED' ||
      message === 'ENROLLMENT_TOKEN_USED') return 410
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
  if (message === 'RELEASE_DUPLICATE' || message === 'RELEASE_STATE_INVALID' ||
      message === 'CLIENT_PACKAGE_DUPLICATE') return 409
  if (PUBLIC_RELEASE_BAD_REQUEST.has(message)) return 400
  if (message.startsWith('RELEASE_') || message.startsWith('SIDECAR_') ||
      message.startsWith('AUTHENTICODE_')) return 500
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
