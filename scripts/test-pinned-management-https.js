const { strict: assert } = require('node:assert')
const { createHash } = require('node:crypto')
const { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { createServer } = require('node:https')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const source = join(electronRoot, 'main', 'modules', 'pinned_https.ts')
const compiler = [join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc'),
  join(electronRoot, 'node_modules', '.ignored', 'typescript', 'bin', 'tsc')].find(existsSync)
const openssl = ['C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe',
  'C:\\Program Files\\Git\\usr\\bin\\openssl.exe'].find(existsSync)
const temporaryRoot = join(root, '.test-tmp')
mkdirSync(temporaryRoot, { recursive: true })
const work = mkdtempSync(join(temporaryRoot, 'pinned-management-'))

function run(args) {
  const result = spawnSync(openssl, args, { cwd: work, encoding: 'utf8' })
  assert.equal(result.status, 0, `openssl ${args.join(' ')} failed:\n${result.stdout}${result.stderr}`)
}

async function rejected(promise, pattern) {
  try { await promise } catch (error) {
    assert.match(String(error?.message || error), pattern)
    return
  }
  assert.fail(`expected rejection matching ${pattern}`)
}

async function main() {
  assert(compiler, 'TypeScript compiler is unavailable')
  assert(openssl, 'OpenSSL is unavailable')
  const output = join(work, 'compiled')
  const compiled = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--types', 'node', '--outDir', output, source],
  { cwd: electronRoot, encoding: 'utf8' })
  assert.equal(compiled.status, 0, `pinned HTTPS compilation failed:\n${compiled.stdout}${compiled.stderr}`)

  writeFileSync(join(work, 'leaf.ext'), 'subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n' +
    'keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=Test Root',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', 'root.key', '-out', 'root.crt'])
  run(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=127.0.0.1', '-keyout', 'leaf.key', '-out', 'leaf.csr'])
  run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'root.crt', '-CAkey', 'root.key', '-CAcreateserial',
    '-days', '1', '-extfile', 'leaf.ext', '-out', 'leaf.crt'])

  const rootDer = spawnSync(openssl, ['x509', '-in', 'root.crt', '-outform', 'DER'], { cwd: work }).stdout
  const rootFingerprint = createHash('sha256').update(rootDer).digest('hex')
  const server = createServer({ key: readFileSync(join(work, 'leaf.key')),
    cert: readFileSync(join(work, 'leaf.crt'), 'utf8') + readFileSync(join(work, 'root.crt'), 'utf8') },
  (request, response) => {
    response.writeHead(201, { 'content-type': 'application/json' })
    response.end('{"registered":true}')
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  try {
    const { postPinnedJson } = require(join(output, 'pinned_https.js'))
    const port = server.address().port
    assert.deepEqual(await postPinnedJson(new URL(`https://127.0.0.1:${port}/enroll`), { deviceId: 'one' },
      rootFingerprint), { registered: true })
    await rejected(postPinnedJson(new URL(`https://127.0.0.1:${port}/enroll`), {}, '0'.repeat(64)),
      /ENROLLMENT_TRUST_ANCHOR_MISMATCH/)
    await rejected(postPinnedJson(new URL(`https://localhost:${port}/enroll`), {}, rootFingerprint),
      /Hostname\/IP does not match certificate/)
  } finally {
    await new Promise((resolve) => server.close(resolve))
  }
  console.log('pinned management HTTPS tests passed')
}

main().finally(() => {
  rmSync(work, { recursive: true, force: true })
  try { rmSync(temporaryRoot) } catch {}
}).catch((error) => { console.error(error); process.exitCode = 1 })
