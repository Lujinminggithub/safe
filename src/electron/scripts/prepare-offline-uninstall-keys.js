const { createPublicKey } = require('node:crypto')
const { mkdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { dirname, isAbsolute, join, resolve } = require('node:path')

const outputPath = join(__dirname, '..', 'dist-electron', 'maintenance', 'offline-uninstall-public-keys.json')

function record(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function exactKeys(value, expected) {
  const actual = Object.keys(value).sort()
  const wanted = [...expected].sort()
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index])
}

function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (!record(value)) throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID')
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}

function validate(document, serialized) {
  if (!record(document) || !exactKeys(document, ['version', 'keys']) || document.version !== 1 ||
      !Array.isArray(document.keys) || document.keys.length < 1 || document.keys.length > 16) {
    throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID')
  }
  const keyIds = new Set()
  for (const key of document.keys) {
    if (!record(key) || !exactKeys(key, ['usage', 'algorithm', 'keyId', 'publicKeyPem']) ||
        key.usage !== 'offline_uninstall' || key.algorithm !== 'ed25519' ||
        typeof key.keyId !== 'string' || !/^offline-[A-Za-z0-9._:-]{1,120}$/u.test(key.keyId) ||
        keyIds.has(key.keyId) || typeof key.publicKeyPem !== 'string' || key.publicKeyPem.length > 8192) {
      throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID')
    }
    let parsed
    try {
      parsed = createPublicKey(key.publicKeyPem)
    } catch {
      throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID')
    }
    if (parsed.asymmetricKeyType !== 'ed25519') throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID')
    keyIds.add(key.keyId)
  }
  if (canonical(document) !== serialized) throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_NON_CANONICAL')
}

function main() {
  rmSync(outputPath, { force: true })
  const configuredPath = process.env.PS_OFFLINE_UNINSTALL_PUBLIC_KEYS_PATH
  if (!configuredPath) throw new Error('PS_OFFLINE_UNINSTALL_PUBLIC_KEYS_PATH_REQUIRED')
  const sourcePath = isAbsolute(configuredPath) ? configuredPath : resolve(process.cwd(), configuredPath)
  let serialized
  let document
  try {
    serialized = readFileSync(sourcePath, 'utf8')
    document = JSON.parse(serialized)
  } catch {
    throw new Error('OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID')
  }
  validate(document, serialized)
  mkdirSync(dirname(outputPath), { recursive: true })
  writeFileSync(outputPath, serialized, { encoding: 'utf8', mode: 0o600 })
}

try {
  main()
} catch (error) {
  rmSync(outputPath, { force: true })
  process.stderr.write(`${error instanceof Error ? error.message : 'OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID'}\n`)
  process.exitCode = 1
}
