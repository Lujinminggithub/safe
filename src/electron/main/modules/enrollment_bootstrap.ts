export interface EnrollmentSigningKey {
  usage: 'policy' | 'task' | 'uninstall'
  algorithm: 'ed25519'
  keyId: string
  publicKeyPem: string
}

export interface EnrollmentBootstrapDocument {
  version: 1
  managementUrl: string
  tenantId: string
  trustAnchorSha256: string
  signingKeys: EnrollmentSigningKey[]
}

const ROOT_FIELDS = ['managementUrl', 'signingKeys', 'tenantId',
  'trustAnchorSha256', 'version'] as const
const KEY_FIELDS = ['algorithm', 'keyId', 'publicKeyPem', 'usage'] as const
const IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const SHA256 = /^[a-f0-9]{64}$/u

function plainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function exactFields(value: Record<string, unknown>, fields: readonly string[]): boolean {
  const names = Object.keys(value).sort()
  const expected = [...fields].sort()
  return names.length === expected.length && names.every((name, index) => name === expected[index])
}

// JSON.parse silently keeps the last duplicate member. This scanner rejects a
// duplicate at every object depth before the document can reach JSON.parse.
function rejectDuplicateKeys(serialized: string): void {
  const stack: Array<{ type: 'object' | 'array'; keys?: Set<string>; expectingKey?: boolean }> = []
  let index = 0
  const whitespace = () => { while (/\s/u.test(serialized[index] ?? '')) index += 1 }
  const readString = (): string => {
    const start = index++
    while (index < serialized.length) {
      if (serialized[index] === '\\') { index += 2; continue }
      if (serialized[index++] === '"') return JSON.parse(serialized.slice(start, index)) as string
    }
    throw new Error('ENROLLMENT_BOOTSTRAP_INVALID')
  }
  while (index < serialized.length) {
    whitespace()
    const character = serialized[index]
    if (character === '{') { stack.push({ type: 'object', keys: new Set(), expectingKey: true }); index += 1; continue }
    if (character === '[') { stack.push({ type: 'array' }); index += 1; continue }
    if (character === '}' || character === ']') { stack.pop(); index += 1; continue }
    const current = stack.at(-1)
    if (character === '"') {
      const member = readString(); whitespace()
      if (current?.type === 'object' && current.expectingKey && serialized[index] === ':') {
        if (current.keys!.has(member)) throw new Error('ENROLLMENT_BOOTSTRAP_DUPLICATE_KEY')
        current.keys!.add(member); current.expectingKey = false
      }
      continue
    }
    if (character === ',') { if (current?.type === 'object') current.expectingKey = true; index += 1; continue }
    index += 1
  }
}

export function parseEnrollmentBootstrap(serialized: string): EnrollmentBootstrapDocument {
  if (Buffer.byteLength(serialized, 'utf8') < 2 || Buffer.byteLength(serialized, 'utf8') > 64 * 1024) {
    throw new Error('ENROLLMENT_BOOTSTRAP_INVALID')
  }
  rejectDuplicateKeys(serialized)
  let value: unknown
  try { value = JSON.parse(serialized) } catch { throw new Error('ENROLLMENT_BOOTSTRAP_INVALID') }
  if (!plainObject(value) || !exactFields(value, ROOT_FIELDS)) throw new Error('ENROLLMENT_BOOTSTRAP_FIELDS_INVALID')
  if (value.version !== 1 || typeof value.managementUrl !== 'string' ||
      typeof value.tenantId !== 'string' || !IDENTIFIER.test(value.tenantId) ||
      typeof value.trustAnchorSha256 !== 'string' || !SHA256.test(value.trustAnchorSha256) ||
      !Array.isArray(value.signingKeys) || value.signingKeys.length < 3 || value.signingKeys.length > 8) {
    throw new Error('ENROLLMENT_BOOTSTRAP_INVALID')
  }
  let management: URL
  try { management = new URL(value.managementUrl) } catch { throw new Error('ENROLLMENT_BOOTSTRAP_INVALID') }
  if (management.protocol !== 'https:') throw new Error('ENROLLMENT_HTTPS_REQUIRED')
  if (management.origin !== value.managementUrl || management.username || management.password ||
      management.pathname !== '/' || management.search || management.hash) throw new Error('ENROLLMENT_BOOTSTRAP_INVALID')
  const usages = new Set<string>()
  const keyIds = new Set<string>()
  const signingKeys = value.signingKeys.map((candidate): EnrollmentSigningKey => {
    if (!plainObject(candidate) || !exactFields(candidate, KEY_FIELDS) ||
        (candidate.usage !== 'policy' && candidate.usage !== 'task' && candidate.usage !== 'uninstall') ||
        candidate.algorithm !== 'ed25519' || typeof candidate.keyId !== 'string' || !IDENTIFIER.test(candidate.keyId) ||
        typeof candidate.publicKeyPem !== 'string' || candidate.publicKeyPem.length < 64 ||
        candidate.publicKeyPem.length > 8192 || keyIds.has(candidate.keyId)) throw new Error('ENROLLMENT_BOOTSTRAP_INVALID')
    usages.add(candidate.usage); keyIds.add(candidate.keyId)
    return { usage: candidate.usage, algorithm: 'ed25519', keyId: candidate.keyId, publicKeyPem: candidate.publicKeyPem }
  })
  if (!['policy', 'task', 'uninstall'].every((usage) => usages.has(usage))) throw new Error('ENROLLMENT_BOOTSTRAP_INVALID')
  return { version: 1, managementUrl: value.managementUrl, tenantId: value.tenantId,
    trustAnchorSha256: value.trustAnchorSha256, signingKeys }
}

export function parseEnrollmentHttpError(statusCode: number, body: Buffer): Error {
  let code = ''
  if (body.length <= 64 * 1024) {
    try {
      const parsed = JSON.parse(body.toString('utf8')) as Record<string, unknown>
      const candidate = typeof parsed.code === 'string' ? parsed.code : typeof parsed.error === 'string' ? parsed.error : ''
      if (/^[A-Z0-9_]{1,96}$/u.test(candidate)) code = candidate
    } catch {}
  }
  const terminal = statusCode === 400 || statusCode === 401 || statusCode === 409 || statusCode === 410 ||
    code === 'ENROLLMENT_INSTALLATION_KEY_CONFLICT'
  return new Error(terminal ? `ENROLLMENT_TERMINAL_${code || `HTTP_${statusCode}`}` : `ENROLLMENT_HTTP_${statusCode}`)
}

export function isTerminalEnrollmentError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error)
  return /^ENROLLMENT_TERMINAL_/u.test(message) || message === 'ENROLLMENT_HTTP_401' || message === 'ENROLLMENT_HTTP_410'
}
