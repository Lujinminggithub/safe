const { createHash, createPrivateKey, createPublicKey, sign, verify } = require('node:crypto')
const { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } = require('node:fs')
const { dirname, isAbsolute, join, relative, resolve } = require('node:path')

const MAX_TTL_MS = 30 * 24 * 60 * 60_000

function record(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value) &&
    (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
}

function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (!record(value)) throw new Error('UPGRADE_CANONICAL_VALUE_INVALID')
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}

function files(root) {
  const result = []
  const visit = (directory) => {
    for (const name of readdirSync(directory)) {
      const path = join(directory, name)
      const metadata = statSync(path)
      if (metadata.isDirectory()) visit(path)
      else if (metadata.isFile()) result.push(path)
      else throw new Error('UPGRADE_PAYLOAD_ENTRY_INVALID')
    }
  }
  visit(root)
  return result.sort((left, right) => Buffer.compare(
    Buffer.from(relative(root, left).replaceAll('\\', '/'), 'utf8'),
    Buffer.from(relative(root, right).replaceAll('\\', '/'), 'utf8')))
}

function payloadHash(root) {
  const hash = createHash('sha256')
  for (const path of files(root)) {
    const name = relative(root, path).replaceAll('\\', '/')
    const content = readFileSync(path)
    hash.update(Buffer.from(`${Buffer.byteLength(name)}:${name}:${content.length}:`, 'utf8'))
    hash.update(content)
  }
  return hash.digest('hex')
}

function argument(name, args) {
  const index = args.indexOf(name)
  if (index < 0 || index + 1 >= args.length || args[index + 1].startsWith('--')) {
    throw new Error(`${name.slice(2).toUpperCase().replaceAll('-', '_')}_REQUIRED`)
  }
  return args[index + 1]
}

function absolute(value) { return isAbsolute(value) ? value : resolve(process.cwd(), value) }

function generate(args) {
  const payloadRoot = absolute(argument('--payload-root', args))
  const version = argument('--version', args)
  const output = absolute(argument('--output', args))
  const publicOutput = absolute(argument('--public-keys-output', args))
  const keyPath = process.env.PS_UPGRADE_SIGNING_KEY_PATH
  const publicKeyPath = process.env.PS_UPGRADE_PUBLIC_KEY_PATH
  const keyId = process.env.PS_UPGRADE_SIGNING_KEY_ID
  if (!keyPath) throw new Error('PS_UPGRADE_SIGNING_KEY_PATH_REQUIRED')
  if (!publicKeyPath) throw new Error('PS_UPGRADE_PUBLIC_KEY_PATH_REQUIRED')
  if (!/^upgrade-[A-Za-z0-9._:-]{1,120}$/u.test(keyId || '')) throw new Error('PS_UPGRADE_SIGNING_KEY_ID_INVALID')
  if (!/^\d+\.\d+\.\d+(?:[.-]\d+)?$/u.test(version)) throw new Error('UPGRADE_VERSION_INVALID')
  const privateKey = createPrivateKey(readFileSync(absolute(keyPath)))
  const publicKey = createPublicKey(readFileSync(absolute(publicKeyPath)))
  if (privateKey.asymmetricKeyType !== 'ed25519' || publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('UPGRADE_SIGNING_KEY_INVALID')
  }
  const keyProbe = Buffer.from('PersonalSafer trusted upgrade key binding', 'utf8')
  const keyProbeSignature = sign(null, keyProbe, privateKey)
  if (!verify(null, keyProbe, publicKey, keyProbeSignature)) {
    throw new Error('UPGRADE_SIGNING_KEY_MISMATCH')
  }
  const issuedAt = new Date(process.env.PS_UPGRADE_ISSUED_AT || Date.now())
  if (!Number.isFinite(issuedAt.valueOf())) throw new Error('UPGRADE_ISSUED_AT_INVALID')
  const ttlDays = Number(process.env.PS_UPGRADE_RELEASE_TTL_DAYS || 30)
  if (!Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > 30) throw new Error('UPGRADE_RELEASE_TTL_INVALID')
  const unsigned = {
    contentSha256: payloadHash(payloadRoot),
    expiresAt: new Date(issuedAt.valueOf() + ttlDays * 24 * 60 * 60_000).toISOString(),
    installationBinding: 'current-installation-required',
    issuedAt: issuedAt.toISOString(),
    keyId,
    version,
  }
  const signature = sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64')
  const document = { ...unsigned, signature }
  const publicDocument = { keys: [{ algorithm: 'ed25519', keyId, publicKeyPem:
    publicKey.export({ format: 'pem', type: 'spki' }).toString(), usage: 'product_upgrade' }], version: 1 }
  mkdirSync(dirname(publicOutput), { recursive: true })
  writeFileSync(publicOutput, canonical(publicDocument), { encoding: 'utf8', mode: 0o600 })
  unsigned.contentSha256 = payloadHash(payloadRoot)
  const finalSignature = sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64')
  mkdirSync(dirname(output), { recursive: true })
  writeFileSync(output, canonical({ ...unsigned, signature: finalSignature }), { encoding: 'utf8', mode: 0o600 })
}

function verifyManifest(args) {
  const manifestPath = absolute(argument('--verify', args))
  const payloadRoot = absolute(argument('--payload-root', args))
  const publicKeyPath = absolute(argument('--public-key', args))
  const installationId = argument('--installation-id', args)
  const expectedInstallationId = argument('--expected-installation-id', args)
  if (installationId !== expectedInstallationId) throw new Error('UPGRADE_INSTALLATION_MISMATCH')
  const serialized = readFileSync(manifestPath)
  if (serialized.length > 16_384) throw new Error('UPGRADE_MANIFEST_INVALID')
  let document
  try { document = JSON.parse(serialized.toString('utf8')) } catch { throw new Error('UPGRADE_MANIFEST_INVALID') }
  if (!record(document) || canonical(document) !== serialized.toString('utf8')) throw new Error('UPGRADE_MANIFEST_NON_CANONICAL')
  const unsigned = { ...document }
  delete unsigned.signature
  const publicKey = createPublicKey(readFileSync(publicKeyPath))
  if (!verify(null, Buffer.from(canonical(unsigned)), publicKey, Buffer.from(String(document.signature), 'base64'))) {
    throw new Error('UPGRADE_SIGNATURE_INVALID')
  }
  const now = Date.parse(argument('--now', args))
  const issuedAt = Date.parse(document.issuedAt)
  const expiresAt = Date.parse(document.expiresAt)
  if (!Number.isFinite(now) || !Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) ||
      now < issuedAt || now >= expiresAt || expiresAt - issuedAt > MAX_TTL_MS) throw new Error('UPGRADE_MANIFEST_EXPIRED')
  if (document.installationBinding !== 'current-installation-required') throw new Error('UPGRADE_BINDING_INVALID')
  if (payloadHash(payloadRoot) !== document.contentSha256) throw new Error('UPGRADE_CONTENT_HASH_MISMATCH')
}

function generateSidecar(args) {
  const installerPath = absolute(argument('--sidecar-installer', args))
  const manifestPath = absolute(argument('--manifest', args))
  const output = absolute(argument('--output', args))
  const keyPath = process.env.PS_UPGRADE_SIGNING_KEY_PATH
  const keyId = process.env.PS_UPGRADE_SIGNING_KEY_ID
  if (!keyPath) throw new Error('PS_UPGRADE_SIGNING_KEY_PATH_REQUIRED')
  if (!/^upgrade-[A-Za-z0-9._:-]{1,120}$/u.test(keyId || '')) throw new Error('PS_UPGRADE_SIGNING_KEY_ID_INVALID')
  const issuedAt = new Date(process.env.PS_UPGRADE_ISSUED_AT || Date.now())
  const ttlDays = Number(process.env.PS_UPGRADE_RELEASE_TTL_DAYS || 30)
  if (!Number.isFinite(issuedAt.valueOf()) || !Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > 30) {
    throw new Error('UPGRADE_RELEASE_TTL_INVALID')
  }
  const manifest = readFileSync(manifestPath)
  const parsed = JSON.parse(manifest.toString('utf8'))
  const unsigned = {
    contentSha256: parsed.contentSha256,
    expiresAt: new Date(issuedAt.valueOf() + ttlDays * 24 * 60 * 60_000).toISOString(),
    installerSha256: createHash('sha256').update(readFileSync(installerPath)).digest('hex'),
    issuedAt: issuedAt.toISOString(),
    keyId,
    manifestSha256: createHash('sha256').update(manifest).digest('hex'),
    version: parsed.version,
  }
  const privateKey = createPrivateKey(readFileSync(absolute(keyPath)))
  const signature = sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64')
  mkdirSync(dirname(output), { recursive: true })
  writeFileSync(output, canonical({ ...unsigned, signature }), { encoding: 'utf8', mode: 0o600 })
}

try {
  const args = process.argv.slice(2)
  if (args.includes('--sidecar-installer')) generateSidecar(args)
  else if (args.includes('--verify')) verifyManifest(args)
  else generate(args)
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : 'UPGRADE_MANIFEST_INVALID'}\n`)
  process.exitCode = 1
}

module.exports = { canonical, payloadHash }
