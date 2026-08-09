export interface ManagementConfig {
  host: string
  port: number
  databaseUrl: string
  redisUrl: string | null
  sessionSecret: string
  masterKey: Buffer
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
  }
}
