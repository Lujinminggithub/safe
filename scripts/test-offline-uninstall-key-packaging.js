const assert = require('node:assert/strict')
const { generateKeyPairSync } = require('node:crypto')
const { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const prepareScript = join(electronRoot, 'scripts', 'prepare-offline-uninstall-keys.js')
const outputPath = join(electronRoot, 'dist-electron', 'maintenance', 'offline-uninstall-public-keys.json')

function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}

function run(sourcePath) {
  const env = { ...process.env }
  delete env.PS_OFFLINE_UNINSTALL_PUBLIC_KEYS_PATH
  if (sourcePath) env.PS_OFFLINE_UNINSTALL_PUBLIC_KEYS_PATH = sourcePath
  return spawnSync(process.execPath, [prepareScript], { cwd: electronRoot, env, encoding: 'utf8' })
}

const directory = mkdtempSync(join(tmpdir(), 'personalsafer-offline-key-package-'))
try {
  rmSync(join(electronRoot, 'dist-electron', 'maintenance'), { recursive: true, force: true })
  let result = run()
  assert.notEqual(result.status, 0, 'production key preparation accepted a missing key path')
  assert.match(`${result.stdout}${result.stderr}`, /PS_OFFLINE_UNINSTALL_PUBLIC_KEYS_PATH_REQUIRED/)
  assert.equal(existsSync(outputPath), false)

  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const publicKeyPem = publicKey.export({ format: 'pem', type: 'spki' }).toString()
  const validDocument = canonical({ version: 1, keys: [{
    usage: 'offline_uninstall', algorithm: 'ed25519', keyId: 'offline-production-2026-01', publicKeyPem,
  }] })
  const validPath = join(directory, 'offline-public-keys.json')
  writeFileSync(validPath, validDocument)
  result = run(validPath)
  assert.equal(result.status, 0, `${result.stdout}${result.stderr}`)
  assert.equal(readFileSync(outputPath, 'utf8'), validDocument)

  const privatePath = join(directory, 'private-material.json')
  writeFileSync(privatePath, canonical({ version: 1, keys: [{
    usage: 'offline_uninstall', algorithm: 'ed25519', keyId: 'offline-production-2026-01', publicKeyPem,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }).toString(),
  }] }))
  result = run(privatePath)
  assert.notEqual(result.status, 0, 'production key preparation accepted private key material')
  assert.match(`${result.stdout}${result.stderr}`, /OFFLINE_UNINSTALL_PUBLIC_KEYS_INVALID/)
  assert.equal(existsSync(outputPath), false, 'failed preparation left a previously trusted staging file')

  const builder = JSON.parse(readFileSync(join(electronRoot, 'electron-builder.yml'), 'utf8'))
  const payloadPreparation = readFileSync(join(electronRoot, 'scripts', 'prepare-upgrade-payload.js'), 'utf8')
  assert.match(payloadPreparation,
    /copy\('dist-electron\/maintenance\/offline-uninstall-public-keys\.json',[\s\S]*?'resources\/maintenance\/offline-uninstall-public-keys\.json'\)/,
    'trusted payload staging does not include the generated offline-uninstall trust document')
  assert(builder.extraResources.some((item) => item.from === 'upgrade-payload/resources' && item.to === '.'),
    'electron-builder does not package the trusted resource staging tree')
  const packageJson = JSON.parse(readFileSync(join(electronRoot, 'package.json'), 'utf8'))
  assert.match(packageJson.scripts.build, /prepare-offline-uninstall-keys\.js.*electron-builder/,
    'production build does not fail-fast while preparing offline uninstall trust')
  process.stdout.write('Offline uninstall public-key packaging contract passed.\n')
} finally {
  rmSync(directory, { recursive: true, force: true })
  rmSync(join(electronRoot, 'dist-electron', 'maintenance'), { recursive: true, force: true })
}
