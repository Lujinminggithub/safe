import { isAbsolute } from 'node:path'

export interface ManagementConfig {
  host: string
  port: number
  databaseUrl: string
  redisUrl: string | null
  sessionSecret: string
  masterKey: Buffer
  tenantId: string
  minimumAgentVersion: string
  managementUrl: string
  tlsCertificatePath: string
  tlsPrivateKeyPath: string
  caCertificatePath: string
  caPrivateKeyPath: string
  policySigningKeyPath: string
  taskSigningKeyPath: string
  uninstallSigningKeyPath: string
  edrRulePackPath: string
  migrationDirectoryPath: string
  clientReleaseStoragePath: string
  clientReleaseTempTtlMs: number
}

type Environment = Record<string, string | undefined>

function parseUrl(value: string | undefined, protocols: readonly string[], code: string): string {
  if (!value) throw new Error(code)
  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    throw new Error(code)
  }
  if (!protocols.includes(parsed.protocol)) throw new Error(code)
  return parsed.toString().replace(/\/$/u, '')
}

function parsePort(value: string | undefined): number {
  if (value === undefined || value === '') return 8443
  const port = Number(value)
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error('CONFIG_PORT_INVALID')
  return port
}

function identifier(value: string | undefined, fallback: string, code: string): string {
  const result = value?.trim() || fallback
  if (!/^[A-Za-z0-9._:-]{1,128}$/u.test(result)) throw new Error(code)
  return result
}

function pathValue(value: string | undefined, fallback: string, code: string): string {
  const result = value?.trim() || fallback
  if (result.length < 1 || result.length > 4096 || /[\u0000-\u001f\u007f]/u.test(result)) throw new Error(code)
  return result
}

function requiredAbsolutePath(value: string | undefined, requiredCode: string, invalidCode: string): string {
  if (value === undefined || value.trim() === '') throw new Error(requiredCode)
  const result = pathValue(value, '', invalidCode)
  if (!isAbsolute(result) || (process.platform === 'win32' && !/^(?:[A-Za-z]:[\\/]|\\\\)/u.test(result))) {
    throw new Error(invalidCode)
  }
  return result
}

function positiveInteger(value: string | undefined, fallback: number, code: string): number {
  const parsed = value === undefined ? fallback : Number(value)
  if (!Number.isSafeInteger(parsed) || parsed < 1) throw new Error(code)
  return parsed
}

export function loadConfig(environment: Environment = process.env): ManagementConfig {
  const databaseUrl = parseUrl(environment.PS_DATABASE_URL, ['postgres:', 'postgresql:'],
    'CONFIG_DATABASE_URL_REQUIRED')
  const sessionSecret = environment.PS_SESSION_SECRET
  if (typeof sessionSecret !== 'string' || sessionSecret.length < 32 || sessionSecret.length > 4096) {
    throw new Error('CONFIG_SESSION_SECRET_INVALID')
  }
  let masterKey: Buffer
  try {
    masterKey = Buffer.from(environment.PS_MASTER_KEY || '', 'base64')
  } catch {
    throw new Error('CONFIG_MASTER_KEY_INVALID')
  }
  if (masterKey.length !== 32) throw new Error('CONFIG_MASTER_KEY_INVALID')
  return {
    host: environment.PS_HOST?.trim() || '0.0.0.0',
    port: parsePort(environment.PS_PORT),
    databaseUrl,
    redisUrl: environment.PS_REDIS_URL
      ? parseUrl(environment.PS_REDIS_URL, ['redis:', 'rediss:'], 'CONFIG_REDIS_URL_INVALID')
      : null,
    sessionSecret,
    masterKey,
    tenantId: identifier(environment.PS_TENANT_ID, 'tenant-local', 'CONFIG_TENANT_ID_INVALID'),
    minimumAgentVersion: environment.PS_MINIMUM_AGENT_VERSION?.trim() || '1.0.0.1',
    managementUrl: parseUrl(environment.PS_MANAGEMENT_URL ?? 'https://localhost:8443', ['https:'],
      'CONFIG_MANAGEMENT_URL_INVALID'),
    tlsCertificatePath: pathValue(environment.PS_TLS_CERT_PATH, '/run/secrets/server.crt', 'CONFIG_TLS_CERT_PATH_INVALID'),
    tlsPrivateKeyPath: pathValue(environment.PS_TLS_KEY_PATH, '/run/secrets/server.key', 'CONFIG_TLS_KEY_PATH_INVALID'),
    caCertificatePath: pathValue(environment.PS_CA_CERT_PATH, '/run/secrets/device-ca.crt', 'CONFIG_CA_CERT_PATH_INVALID'),
    caPrivateKeyPath: pathValue(environment.PS_CA_KEY_PATH, '/run/secrets/device-ca.key', 'CONFIG_CA_KEY_PATH_INVALID'),
    policySigningKeyPath: pathValue(environment.PS_POLICY_SIGNING_KEY_PATH, '/run/secrets/policy-signing.key',
      'CONFIG_POLICY_KEY_PATH_INVALID'),
    taskSigningKeyPath: pathValue(environment.PS_TASK_SIGNING_KEY_PATH, '/run/secrets/task-signing.key',
      'CONFIG_TASK_KEY_PATH_INVALID'),
    uninstallSigningKeyPath: pathValue(environment.PS_UNINSTALL_SIGNING_KEY_PATH,
      '/run/secrets/uninstall-signing.key', 'CONFIG_UNINSTALL_KEY_PATH_INVALID'),
    edrRulePackPath: pathValue(environment.PS_EDR_RULE_PACK_PATH, '/opt/personalsafer/rules/edr-rule-pack.v2.json',
      'CONFIG_EDR_RULE_PACK_PATH_INVALID'),
    migrationDirectoryPath: pathValue(environment.PS_MIGRATION_DIR, '/opt/personalsafer/migrations',
      'CONFIG_MIGRATION_PATH_INVALID'),
    clientReleaseStoragePath: requiredAbsolutePath(environment.PS_CLIENT_RELEASE_STORAGE_PATH,
      'CONFIG_CLIENT_RELEASE_STORAGE_PATH_REQUIRED', 'CONFIG_CLIENT_RELEASE_STORAGE_PATH_INVALID'),
    clientReleaseTempTtlMs: positiveInteger(environment.PS_CLIENT_RELEASE_TEMP_TTL_MS, 24 * 60 * 60 * 1000,
      'CONFIG_CLIENT_RELEASE_TEMP_TTL_INVALID'),
  }
}
