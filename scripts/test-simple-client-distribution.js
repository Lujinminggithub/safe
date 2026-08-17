const assert = require('node:assert/strict')
const { mkdtempSync, rmSync } = require('node:fs')
const { readFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { buildSync } = require('../src/electron/node_modules/esbuild')

const root = resolve(__dirname, '..')
const read = (path) => readFileSync(join(root, path), 'utf8')
const service = read('src/management/src/client_release/simple_package_service.ts')
const routes = read('src/management/src/routes/simple_packages.ts')
const server = read('src/management/src/server.ts')
const bootstrap = read('src/electron/main/modules/enrollment_bootstrap.ts')
const enrollment = read('src/electron/main/modules/agent_enrollment.ts')
const agentRoute = read('src/management/src/routes/agent_enrollment.ts')
const installer = read('src/electron/build/installer.nsh')
const native = read('src/native/src/broker/service_main.cpp')

assert(service.includes("name: 'PersonalSafer-bootstrap.json'"), 'ZIP does not include the bootstrap document')
assert(service.includes("archive.file(executablePath, { name: executableName })"), 'ZIP does not stream the EXE')
assert(!service.includes('enrollmentToken'), 'simple package service still emits an enrollment token')
assert(!service.includes('sidecar'), 'simple package service still depends on a PSUP sidecar')
assert(!service.includes('Authenticode'), 'simple package service still performs Authenticode validation')
assert(routes.includes("/downloads/PersonalSafer-latest.zip"), 'fixed public download route is missing')
assert(routes.includes("'no-cache'"), 'fixed public download does not resolve the current pointer per request')
assert(routes.includes('CLIENT_RELEASE_LEGACY_RETIRED'), 'legacy deployment routes are not retired')
assert(server.includes('new SimplePackageService'), 'management runtime is not wired to simple packages')
assert(!server.includes('OsslsigncodeVerifier'), 'management runtime still requires Authenticode')
assert(!server.includes('SidecarVerifier'), 'management runtime still requires PSUP verification')
assert(!bootstrap.includes('enrollmentToken'), 'client bootstrap parser still accepts registration secrets')
assert(enrollment.includes('loadOrCreateDeviceManagementId'), 'client does not persist its deterministic device ID')
for (const field of ['deviceId', 'installationId', 'publicKeySha256']) {
  assert(enrollment.includes(field), `client enrollment body omits ${field}`)
  assert(agentRoute.includes(field), `management enrollment route omits ${field}`)
}
assert(installer.includes('$EXEDIR\\PersonalSafer-bootstrap.json'), 'installer uses the retired bootstrap filename')
const installerInit = installer.slice(installer.indexOf('!macro customInit'), installer.indexOf('!macro customInstall'))
assert(!installerInit.includes('UPGRADE_BASELINE_REINSTALL_REQUIRED'),
  'installer still rejects pre-trusted-upgrade baseline versions')
assert(!installerInit.includes('--authorize-upgrade'), 'installer still depends on trusted upgrade authorization')
assert(!installerInit.includes('upgrade-manifest.json'), 'installer still embeds the retired PSUP upgrade manifest')
assert.match(installerInit,
  /ExecWait '"\$PLUGINSDIR\\PersonalSaferCurrentUninstaller\.exe" _\?=\$R0' \$R5/,
  'existing installations are not removed through the current interactive authorized uninstaller')
assert.doesNotMatch(installerInit, /ExecWait '\$R1 _\?=\$R0' \$R5/,
  'existing installations still execute the obsolete registered uninstaller')
assert(!installerInit.includes('QuietUninstallString'),
  'installer can still select a silent uninstaller and bypass the authorization UI')
assert(native.includes('L"PersonalSafer-bootstrap.json"'), 'native host uses the retired bootstrap filename')
const bootstrapResolver = native.slice(native.indexOf('bool ResolveEnrollmentBootstrapFromLauncher'),
  native.indexOf('ULONGLONG UnixTimeMilliseconds'))
assert(bootstrapResolver.includes('QueryFullProcessImageNameW'),
  'native bootstrap source is not derived from the live installer process')
assert(!bootstrapResolver.includes('VerifyLauncherSignature'),
  'simple distribution still requires an Authenticode-trusted installer')

const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-simple-distribution-'))
try {
  const outfile = join(outputRoot, 'bootstrap.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/enrollment_bootstrap.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const { parseEnrollmentBootstrap } = require(outfile)
  const key = (usage) => ({ usage, algorithm: 'ed25519', keyId: `${usage}-key`,
    publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END PUBLIC KEY-----\n' })
  const document = { version: 1, managementUrl: 'https://management.example.test', tenantId: 'tenant-a',
    trustAnchorSha256: 'a'.repeat(64), signingKeys: [key('policy'), key('task'), key('uninstall')] }
  assert.deepEqual(parseEnrollmentBootstrap(JSON.stringify(document)), document)
  assert.throws(() => parseEnrollmentBootstrap(JSON.stringify({ ...document, enrollmentToken: 'secret' })),
    /ENROLLMENT_BOOTSTRAP_FIELDS_INVALID/)
} finally { rmSync(outputRoot, { recursive: true, force: true }) }

process.stdout.write('Simple client distribution contract passed.\n')
