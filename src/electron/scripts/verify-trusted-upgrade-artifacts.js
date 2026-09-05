const { createHash } = require('node:crypto')
const { existsSync, readFileSync } = require('node:fs')
const { spawnSync } = require('node:child_process')
const { join, resolve } = require('node:path')

const electronRoot = join(__dirname, '..')
const builderConfig = readFileSync(join(electronRoot, 'electron-builder.yml'), 'utf8')
const artifactName = JSON.parse(builderConfig).artifactName
if (typeof artifactName !== 'string' || !artifactName.endsWith('.${ext}')) {
  throw new Error('INSTALLER_ARTIFACT_NAME_INVALID')
}
const installer = resolve(process.argv[2] || join(electronRoot, '..', '..', 'dist',
  artifactName.replace('${ext}', 'exe')))
const sidecarPath = installer.replace(/\.exe$/iu, '.psup')
const broker = join(electronRoot, '..', 'native', 'build', 'Release', 'PersonalSaferBroker.exe')
const expectedPin = (process.env.PS_UPGRADE_SIGNER_SHA256 || '').toLowerCase()
if (!/^[a-f0-9]{64}$/u.test(expectedPin)) throw new Error('PS_UPGRADE_SIGNER_SHA256_REQUIRED')
if (!existsSync(installer) || !existsSync(sidecarPath) || !existsSync(broker)) {
  throw new Error('TRUSTED_UPGRADE_ARTIFACT_MISSING')
}

const escaped = installer.replaceAll("'", "''")
const powershell = [
  `$signature = Get-AuthenticodeSignature -LiteralPath '${escaped}'`,
  `$certificate = $signature.SignerCertificate`,
  `if ($null -eq $certificate) { exit 3 }`,
  `$algorithm = [System.Security.Cryptography.HashAlgorithmName]::SHA256`,
  `$pin = $certificate.GetCertHashString($algorithm).ToLowerInvariant()`,
  `[Console]::Out.WriteLine(($signature.Status.ToString() + '|' + $pin))`,
].join('; ')
const signature = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', powershell],
  { encoding: 'utf8', windowsHide: true, timeout: 30_000 })
if (signature.status !== 0) throw new Error(`INSTALLER_AUTHENTICODE_UNAVAILABLE:${signature.status}`)
const [status, actualPin] = signature.stdout.trim().split('|')
const allowTestRoot = process.env.PS_ALLOW_UNTRUSTED_TEST_SIGNER === '1'
if (status !== 'Valid' && !(allowTestRoot && status === 'UnknownError')) {
  throw new Error(`INSTALLER_AUTHENTICODE_INVALID:${status}`)
}
if (actualPin !== expectedPin) throw new Error('INSTALLER_SIGNER_PIN_MISMATCH')

let sidecar
try { sidecar = JSON.parse(readFileSync(sidecarPath, 'utf8')) } catch { throw new Error('UPGRADE_SIDECAR_INVALID') }
const installerSha256 = createHash('sha256').update(readFileSync(installer)).digest('hex')
if (sidecar.installerSha256 !== installerSha256) throw new Error('UPGRADE_SIDECAR_INSTALLER_HASH_MISMATCH')
const pinContract = spawnSync(broker, ['--signer-pin-contract-test',
  `--expected-signer-pin=${expectedPin}`], { encoding: 'utf8', windowsHide: true, timeout: 30_000 })
if (pinContract.status !== 0 || pinContract.stdout !== '' || pinContract.stderr !== '') {
  throw new Error(`NATIVE_BROKER_SIGNER_PIN_MISMATCH:${pinContract.status}`)
}
console.log(`[trusted-upgrade-artifacts] verified ${installer}`)
