const { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } = require('node:fs')
const { spawnSync } = require('node:child_process')
const { createHash } = require('node:crypto')
const { dirname, join, relative } = require('node:path')
const { tmpdir } = require('node:os')

const electronRoot = join(__dirname, '..')
const source = join(electronRoot, '..', 'native', 'build', 'Release', 'PersonalSaferBroker.exe')
const destination = join(electronRoot, 'broker', 'PersonalSaferBroker.exe')
if (!/^[a-fA-F0-9]{64}$/.test(process.env.PS_UPGRADE_SIGNER_SHA256 || '')) {
  throw new Error('PS_UPGRADE_SIGNER_SHA256_REQUIRED')
}
if (!existsSync(source)) throw new Error(`NATIVE_BROKER_BUILD_REQUIRED:${source}`)
const contracts = ['--broker-auth-contract-test', '--authorize-uninstall-contract-test',
  '--authorize-upgrade-contract-test', '--trusted-upgrade-capability-contract-test']
const verifyContracts = (executable) => {
  for (const contract of contracts) {
    const result = spawnSync(executable, [contract], { encoding: 'utf8', windowsHide: true, timeout: 30_000 })
    if (result.status !== 0 || result.stdout !== '' || result.stderr !== '') {
      throw new Error(`NATIVE_BROKER_CONTRACT_FAILED:${contract}:${result.status}`)
    }
  }
  const pin = spawnSync(executable, ['--signer-pin-contract-test',
    `--expected-signer-pin=${process.env.PS_UPGRADE_SIGNER_SHA256}`],
  { encoding: 'utf8', windowsHide: true, timeout: 30_000 })
  if (pin.status !== 0 || pin.stdout !== '' || pin.stderr !== '') {
    throw new Error(`NATIVE_BROKER_SIGNER_PIN_MISMATCH:${pin.status}`)
  }
  const root = mkdtempSync(join(tmpdir(), 'ps-native-broker-contract-'))
  try {
    mkdirSync(join(root, 'a'))
    writeFileSync(join(root, 'a', 'child'), 'nested')
    writeFileSync(join(root, 'a.ext'), 'extension')
    const files = [join(root, 'a', 'child'), join(root, 'a.ext')].sort((left, right) =>
      Buffer.compare(Buffer.from(relative(root, left).replaceAll('\\', '/')),
        Buffer.from(relative(root, right).replaceAll('\\', '/'))))
    const hash = createHash('sha256')
    for (const path of files) {
      const name = relative(root, path).replaceAll('\\', '/')
      const content = readFileSync(path)
      hash.update(Buffer.from(`${Buffer.byteLength(name)}:${name}:${content.length}:`))
      hash.update(content)
    }
    const result = spawnSync(executable, ['--payload-hash-contract-test', `--payload-root=${root}`,
      `--expected-hash=${hash.digest('hex')}`], { encoding: 'utf8', windowsHide: true, timeout: 30_000 })
    if (result.status !== 0) throw new Error(`NATIVE_BROKER_CONTRACT_FAILED:--payload-hash-contract-test:${result.status}`)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
verifyContracts(source)
mkdirSync(dirname(destination), { recursive: true })
const temporary = `${destination}.${process.pid}.tmp`
rmSync(temporary, { force: true })
copyFileSync(source, temporary)
rmSync(destination, { force: true })
renameSync(temporary, destination)
const sha256 = (path) => createHash('sha256').update(require('node:fs').readFileSync(path)).digest('hex')
if (sha256(source) !== sha256(destination)) throw new Error('NATIVE_BROKER_COPY_HASH_MISMATCH')
verifyContracts(destination)
console.log(`[verify-native-broker] verified ${source}`)
