const assert = require('node:assert/strict')
const { execFileSync, spawnSync } = require('node:child_process')
const { generateKeyPairSync, verify } = require('node:crypto')
const { mkdtempSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const generator = join(root, 'src/electron/scripts/generate-upgrade-manifest.js')
const temp = mkdtempSync(join(tmpdir(), 'ps-upgrade-manifest-'))
const payload = join(temp, 'payload')
const output = join(temp, 'upgrade-manifest.json')
const publicOutput = join(temp, 'upgrade-public-keys.json')
mkdirSync(join(payload, 'resources'), { recursive: true })
mkdirSync(join(payload, 'a'), { recursive: true })
writeFileSync(join(payload, 'PersonalSafer.exe'), 'client-v2')
writeFileSync(join(payload, 'resources', 'PersonalSaferBroker.exe'), 'broker-v2')
writeFileSync(join(payload, 'a', 'child'), 'nested')
writeFileSync(join(payload, 'a.ext'), 'extension')

const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const privatePath = join(temp, 'upgrade-private.pem')
const publicPath = join(temp, 'upgrade-public.pem')
writeFileSync(privatePath, privateKey.export({ format: 'pem', type: 'pkcs8' }))
writeFileSync(publicPath, publicKey.export({ format: 'pem', type: 'spki' }))

const env = {
  ...process.env,
  PS_UPGRADE_SIGNING_KEY_PATH: privatePath,
  PS_UPGRADE_PUBLIC_KEY_PATH: publicPath,
  PS_UPGRADE_SIGNING_KEY_ID: 'upgrade-prod-2026',
  PS_UPGRADE_ISSUED_AT: '2026-08-12T00:00:00.000Z',
}
execFileSync(process.execPath, [generator, '--payload-root', payload, '--version', '1.0.0.2',
  '--output', output, '--public-keys-output', publicOutput], { env, stdio: 'pipe' })

const serialized = readFileSync(output, 'utf8')
const manifest = JSON.parse(serialized)
assert.deepEqual(Object.keys(manifest), [
  'contentSha256', 'expiresAt', 'installationBinding', 'issuedAt', 'keyId', 'signature', 'version',
])
assert.match(manifest.contentSha256, /^[a-f0-9]{64}$/)
assert.equal(manifest.installationBinding, 'current-installation-required')
assert.equal(manifest.keyId, 'upgrade-prod-2026')
const unsigned = { ...manifest }
delete unsigned.signature
const canonical = JSON.stringify(unsigned, Object.keys(unsigned).sort())
assert.equal(verify(null, Buffer.from(canonical), publicKey, Buffer.from(manifest.signature, 'base64')), true)
assert.deepEqual(JSON.parse(readFileSync(publicOutput, 'utf8')).keys[0].usage, 'product_upgrade')

const nativeBroker = process.env.PS_TASK8_BROKER_CONTRACT ||
  join(root, 'src/native/build/Release/PersonalSaferBroker.exe')
const nodeOnly = process.argv.includes('--node-only')
if (!nodeOnly) {
  const nativeHash = spawnSync(nativeBroker,
    ['--payload-hash-contract-test', `--payload-root=${payload}`, `--expected-hash=${manifest.contentSha256}`],
    { encoding: 'utf8' })
  assert.equal(nativeHash.status, 0, `Node/native payload hash ordering differs: ${nativeHash.stderr}`)
}

const afterTenMinutes = spawnSync(process.execPath, [generator, '--verify', output, '--payload-root', payload,
  '--public-key', publicPath, '--installation-id', 'install-a', '--expected-installation-id', 'install-a',
  '--now', '2026-08-12T00:11:00.000Z'], { encoding: 'utf8' })
assert.equal(afterTenMinutes.status, 0, afterTenMinutes.stderr)

const installerFixture = join(temp, 'PersonalSafer Setup 1.0.0.2.exe')
const sidecarFixture = join(temp, 'PersonalSafer Setup 1.0.0.2.psup')
writeFileSync(installerFixture, 'signed-installer-fixture')
execFileSync(process.execPath, [generator, '--sidecar-installer', installerFixture,
  '--manifest', output, '--output', sidecarFixture], { env, stdio: 'pipe' })
const sidecar = JSON.parse(readFileSync(sidecarFixture, 'utf8'))
assert.deepEqual(Object.keys(sidecar), ['contentSha256', 'expiresAt', 'installerSha256', 'issuedAt',
  'keyId', 'manifestSha256', 'signature', 'version'])
assert.equal(sidecar.contentSha256, manifest.contentSha256)
assert.match(sidecar.installerSha256, /^[a-f0-9]{64}$/)

writeFileSync(join(payload, 'PersonalSafer.exe'), 'client-tampered')
const tampered = spawnSync(process.execPath, [generator, '--verify', output, '--payload-root', payload,
  '--public-key', publicPath, '--installation-id', 'install-a', '--expected-installation-id', 'install-a',
  '--now', '2026-08-12T00:01:00.000Z'], { encoding: 'utf8' })
assert.notEqual(tampered.status, 0)
assert.match(tampered.stderr, /UPGRADE_CONTENT_HASH_MISMATCH/)

const expired = spawnSync(process.execPath, [generator, '--verify', output, '--payload-root', payload,
  '--public-key', publicPath, '--installation-id', 'install-a', '--expected-installation-id', 'install-a',
  '--now', '2026-08-13T00:01:00.000Z'], { encoding: 'utf8' })
assert.notEqual(expired.status, 0)

const crossInstall = spawnSync(process.execPath, [generator, '--verify', output, '--payload-root', payload,
  '--public-key', publicPath, '--installation-id', 'install-b', '--expected-installation-id', 'install-a',
  '--now', '2026-08-12T00:01:00.000Z'], { encoding: 'utf8' })
assert.notEqual(crossInstall.status, 0)
assert.match(crossInstall.stderr, /UPGRADE_INSTALLATION_MISMATCH/)

const missingKey = spawnSync(process.execPath, [generator, '--payload-root', payload, '--version', '1.0.0.2',
  '--output', join(temp, 'missing.json'), '--public-keys-output', join(temp, 'missing-keys.json')],
{ env: { ...process.env, PS_UPGRADE_SIGNING_KEY_PATH: '', PS_UPGRADE_PUBLIC_KEY_PATH: '' }, encoding: 'utf8' })
assert.notEqual(missingKey.status, 0)
assert.match(missingKey.stderr, /PS_UPGRADE_SIGNING_KEY_PATH_REQUIRED/)

const { publicKey: wrongPublicKey } = generateKeyPairSync('ed25519')
const wrongPublicPath = join(temp, 'wrong-upgrade-public.pem')
writeFileSync(wrongPublicPath, wrongPublicKey.export({ format: 'pem', type: 'spki' }))
const mismatchedKey = spawnSync(process.execPath, [generator, '--payload-root', payload, '--version', '1.0.0.2',
  '--output', join(temp, 'mismatch.json'), '--public-keys-output', join(temp, 'mismatch-keys.json')],
{ env: { ...env, PS_UPGRADE_PUBLIC_KEY_PATH: wrongPublicPath }, encoding: 'utf8' })
assert.notEqual(mismatchedKey.status, 0)
assert.match(mismatchedKey.stderr, /UPGRADE_SIGNING_KEY_MISMATCH/)

const installer = readFileSync(join(root, 'src/electron/build/installer.nsh'), 'utf8')
const service = readFileSync(join(root, 'src/native/src/broker/service_main.cpp'), 'utf8')
const receiptSource = readFileSync(join(root, 'src/native/src/broker/uninstall_authorization.cpp'), 'utf8')
assert.match(installer, /--authorize-upgrade/)
assert.doesNotMatch(installer, /--maintenance-stop/)
assert.match(installer, /--trusted-upgrade-session=/)
assert.doesNotMatch(installer, /--trusted-upgrade-session=\"\$PLUGINSDIR\\upgrade-manifest\.json\"/)
assert.match(installer, /Pop \$TrustedUpgradeSession/)
assert.match(installer, /UPGRADE_BASELINE_REINSTALL_REQUIRED/)
assert.match(installer, /\/S[\s\S]{0,160}--trusted-upgrade-session=/)
assert.match(installer, /PersonalSaferUpgrade\.psup/)
assert.match(installer, /CopyFiles \/SILENT "\$EXEDIR\\\$R8\.psup" "\$APPDATA\\PersonalSafer\\maintenance\\PersonalSaferUpgrade\.psup"/)
assert.match(installer, /Delete \/REBOOTOK "\$APPDATA\\PersonalSafer\\maintenance\\PersonalSaferUpgrade\.psup"/)
assert.match(service, /product_repair/)
assert.match(service, /launcherCreationTime/)
assert.match(service, /manifestSha256/)
assert.match(service, /payloadRoot/)
assert.match(service, /UPGRADE_CONTENT_HASH_MISMATCH/)
assert.match(service, /WinVerifyTrust/)
assert.match(service, /ResolveTrustedUpgradeLauncher/)
assert.match(service, /PS_UPGRADE_SIGNER_SHA256/)
assert.match(service, /#error PS_UPGRADE_SIGNER_SHA256_REQUIRED/)
assert.match(service, /CERT_SHA256_HASH_PROP_ID/)
assert.match(service, /WTHelperProvDataFromStateData/)
assert.match(service, /WTHelperGetProvSignerFromChain/)
assert.match(service, /\.psup/)
assert.match(service, /wprintf\(L"%ls\\n", receiptPath\.c_str\(\)\)/)
assert.match(receiptSource, /BuildLauncherReceiptSddl/)
assert.match(receiptSource, /FRSD/)
assert.match(service, /--authorize-upgrade-contract-test/)
assert.match(service, /--signer-pin-contract-test/)

const packageJson = readFileSync(join(root, 'src/electron/package.json'), 'utf8')
assert.match(packageJson, /verify-native-broker/)
assert.match(packageJson, /prepare-upgrade-payload/)
assert.match(packageJson, /--payload-root[ =][^&"]*upgrade-payload/)
const builder = readFileSync(join(root, 'src/electron/electron-builder.yml'), 'utf8')
assert.match(builder, /upgrade-payload/)
assert.match(builder, /"signingHashAlgorithms"\s*:\s*\[\s*"sha256"\s*\]/)
assert.doesNotMatch(builder, /"signingHashAlgorithms"[^\n]*sha1/)
assert.doesNotMatch(builder, /"from": "broker"/)
const binding = readFileSync(join(root, 'src/native/binding.gyp'), 'utf8')
assert.match(binding, /upgrade-signer-define\.js/)
const signerDefine = readFileSync(join(root, 'src/native/scripts/upgrade-signer-define.js'), 'utf8')
assert.match(signerDefine, /PS_UPGRADE_SIGNER_SHA256/)
assert.match(signerDefine, /\{64\}/)
const signerDefineResult = spawnSync(process.execPath,
  [join(root, 'src/native/scripts/upgrade-signer-define.js')], {
    encoding: 'utf8',
    env: { ...process.env, PS_UPGRADE_SIGNER_SHA256: 'a'.repeat(64) }
  })
assert.equal(signerDefineResult.status, 0)
assert.equal(signerDefineResult.stdout, `PS_UPGRADE_SIGNER_SHA256="${'a'.repeat(64)}"`)
const signerGate = join(root, 'src/electron/scripts/verify-upgrade-signing-environment.js')
assert.match(readFileSync(signerGate, 'utf8'), /CSC_LINK_REQUIRED/)
assert.match(readFileSync(signerGate, 'utf8'), /CSC_KEY_PASSWORD_REQUIRED/)
assert.match(readFileSync(signerGate, 'utf8'), /PS_UPGRADE_SIGNER_SHA256_REQUIRED/)
assert.match(packageJson, /verify-upgrade-signing-environment/)
assert.match(packageJson, /verify-trusted-upgrade-artifacts/)
const artifactVerifier = readFileSync(join(root,
  'src/electron/scripts/verify-trusted-upgrade-artifacts.js'), 'utf8')
assert.match(artifactVerifier, /Get-AuthenticodeSignature/)
assert.match(artifactVerifier, /installerSha256/)
assert.match(artifactVerifier, /--signer-pin-contract-test/)

console.log('Trusted upgrade ticket contract passed.')
