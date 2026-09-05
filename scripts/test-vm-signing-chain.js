const assert = require('node:assert/strict')
const { existsSync, readFileSync } = require('node:fs')
const { spawnSync } = require('node:child_process')
const { join } = require('node:path')

const root = join(__dirname, '..')
const secrets = join(root, '.build-test-secrets-20260813')
const rootCertificate = join(secrets, 'codesign-root.cert.pem')
const leafCertificate = join(secrets, 'codesign.cert.pem')
const openssl = process.env.OPENSSL_PATH || 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe'

assert.ok(existsSync(rootCertificate), 'VM signing root certificate is missing')
assert.ok(existsSync(leafCertificate), 'VM signing leaf certificate is missing')

const run = (args) => {
  const result = spawnSync(openssl, args, { encoding: 'utf8', windowsHide: true })
  assert.equal(result.status, 0, `${args.join(' ')} failed: ${result.stderr}`)
  return `${result.stdout}${result.stderr}`
}

const rootText = run(['x509', '-in', rootCertificate, '-noout', '-text'])
const leafText = run(['x509', '-in', leafCertificate, '-noout', '-text'])
assert.match(rootText, /Basic Constraints:\s*critical\s*CA:TRUE/u)
assert.match(rootText, /Key Usage:\s*critical\s*Certificate Sign, CRL Sign/u)
assert.match(leafText, /Basic Constraints:\s*critical\s*CA:FALSE/u)
assert.match(leafText, /Key Usage:\s*critical\s*Digital Signature/u)
assert.match(leafText, /Extended Key Usage:\s*(?:critical\s*)?Code Signing/u)
assert.match(run(['verify', '-CAfile', rootCertificate, leafCertificate]), /: OK\s*$/u)

const fingerprint = run(['x509', '-in', leafCertificate, '-noout', '-fingerprint', '-sha256'])
  .split('=', 2)[1].replaceAll(':', '').trim().toLowerCase()
assert.equal(fingerprint, readFileSync(join(secrets, 'signer-pin.txt'), 'utf8').trim().toLowerCase())
console.log('VM signing certificate chain contract passed.')
