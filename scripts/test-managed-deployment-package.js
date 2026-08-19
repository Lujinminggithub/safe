const assert = require('node:assert/strict')
const { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { buildSync } = require('../src/electron/node_modules/esbuild')

const root = resolve(__dirname, '..')
const installer = readFileSync(join(root, 'src/electron/build/installer.nsh'), 'utf8')
const nativeHost = readFileSync(join(root, 'src/native/src/broker/service_main.cpp'), 'utf8')
const packageDocument = JSON.parse(readFileSync(join(root, 'src/electron/package.json'), 'utf8'))
const builderDocument = JSON.parse(readFileSync(join(root, 'src/electron/electron-builder.yml'), 'utf8'))
const systemBroker = readFileSync(join(root, 'src/electron/main/modules/system_broker.ts'), 'utf8')
const releaseVersion = '1.0.0.13'

assert.equal(packageDocument.version, '1.0.0-13')
assert.equal(builderDocument.buildVersion, releaseVersion)
assert.equal(builderDocument.artifactName, `PersonalSafer Setup ${releaseVersion}.\${ext}`)
assert.ok(!packageDocument.scripts.build.includes('generate-upgrade-manifest'))
assert.ok(!packageDocument.scripts.build.includes('verify-trusted-upgrade-artifacts'))
assert.ok(!packageDocument.scripts.build.includes('.psup'))
assert.ok(systemBroker.includes(`agentVersion: process.env.npm_package_version || '${releaseVersion}'`))
assert.ok(systemBroker.includes(`agentVersion: '${releaseVersion}'`))

for (const required of [
  '$EXEDIR\\PersonalSafer-bootstrap.json',
  '$APPDATA\\PersonalSafer\\agent\\enrollment-bootstrap.json',
  '--validate-enrollment-bootstrap',
  '--stage-enrollment-bootstrap',
  '--rollback-failed-install',
  "System::Call 'kernel32::GetCurrentProcessId() i.r9'",
  '--launcher-pid=$9',
]) assert.ok(installer.includes(required), `installer contract missing ${required}`)
assert.ok(!installer.includes('$PID'), 'installer must not use an uninitialized NSIS PID variable')
assert.ok(installer.indexOf('--validate-enrollment-bootstrap') < installer.indexOf('ps_run_native_maintenance:'),
  'deployment bootstrap must be validated before an installed product is removed')
assert.ok(installer.includes('SetShellVarContext all'),
  'installer must resolve $APPDATA against the all-users ProgramData profile')
assert.ok(!installer.includes('$LOCALAPPDATA\\PersonalSafer\\agent\\enrollment-bootstrap.json'),
  'enrollment bootstrap must never be staged in an interactive user profile')
assert.ok(!installer.includes('--enrollment-token='), 'enrollment token must not cross a command line')
assert.ok(!installer.includes('--enrollment-bootstrap='), 'installer must not pass an attacker-controlled bootstrap path')
assert.ok(nativeHost.includes('ResolveEnrollmentBootstrapFromLauncher'),
  'native bootstrap source must be derived from the verified launcher process')
assert.ok(nativeHost.includes('PersonalSafer-bootstrap.json'), 'native bootstrap source uses the retired filename')
assert.ok(!nativeHost.includes('"enrollmentToken"'), 'native bootstrap still requires an enrollment token')
const stageEntry = nativeHost.slice(nativeHost.indexOf('if (argc >= 2 && _wcsicmp(argv[1], L"--stage-enrollment-bootstrap")'),
  nativeHost.indexOf('if (argc >= 2 && _wcsicmp(argv[1], L"--rollback-failed-install")'))
assert.ok(stageEntry.includes('RunEnrollmentBootstrapThroughScm(launcherProcessId)'),
  'elevated installer must delegate protected bootstrap staging to a LocalSystem worker')
assert.ok(!stageEntry.includes('StageEnrollmentBootstrapFile('),
  'elevated installer must not write directly into the SYSTEM-only bootstrap directory')
const stageService = nativeHost.slice(nativeHost.indexOf('void WINAPI EnrollmentBootstrapServiceMain'),
  nativeHost.indexOf('bool CreateMaintenanceServiceName'))
assert.ok(stageService.includes('IsRunningAsLocalSystem()'),
  'bootstrap staging worker must fail closed unless it is running as LocalSystem')
assert.ok(stageService.includes('ResolveEnrollmentBootstrapFromLauncher'),
  'bootstrap staging worker must resolve the fixed source from the live installer process')
assert.ok(stageService.includes('StageEnrollmentBootstrapFile'),
  'bootstrap staging worker does not perform the protected write')
assert.ok(nativeHost.includes('SecureDeleteEnrollmentBootstrap'),
  'native rollback must securely erase the staged bearer')
assert.ok(!/StageEnrollmentBootstrapFile[\s\S]{0,2500}CopyFileW/u.test(nativeHost),
  'native staging must not reopen the source with CopyFileW after validation')
const rollback = installer.slice(installer.indexOf('ps_broker_failed:'), installer.indexOf('ps_broker_ready:'))
for (const marker of ['--rollback-failed-install', 'DeleteRegKey HKLM "${PS_SERVICE_KEY}"',
  'Delete /REBOOTOK "$SYSDIR\\drivers\\PersonalSafer.sys"']) {
  assert.ok(rollback.includes(marker), `post-stage rollback contract missing ${marker}`)
}
const stagedTransaction = installer.slice(installer.indexOf('ps_management_bootstrap_ready:'),
  installer.indexOf('ps_client_active_ready:'))
assert.match(stagedTransaction,
  /StrCmp \$0 "0" ps_malware_storage_ready\s+StrCpy \$2 [^\r\n]+\s+Goto ps_broker_failed/u,
  'malware signature ACL failure must converge on the post-stage rollback')
for (const branch of stagedTransaction.split(/\r?\n(?=ps_[a-z0-9_]+:)/u)) {
  if (/failed:/u.test(branch) && !/ps_broker_failed:/u.test(branch)) {
    assert.ok(!/^\s*Abort\s*$/mu.test(branch), 'post-stage failure branch must not directly Abort')
    assert.ok(!/^\s*Return\s*$/mu.test(branch), 'post-stage failure branch must not directly Return')
  }
}
assert.match(installer, /deployment configuration[^\r\n]*required/iu,
  'a bare installer must fail with a stable deployment configuration error')
for (const required of ['FILE_FLAG_OPEN_REPARSE_POINT', 'FILE_ATTRIBUTE_REPARSE_POINT',
  'kMaximumEnrollmentBootstrapBytes', 'ValidateEnrollmentBootstrapFile', 'StageEnrollmentBootstrapFile']) {
  assert.ok(nativeHost.includes(required), `native bootstrap boundary missing ${required}`)
}

const outputRoot = mkdtempSync(join(root, '.task5-enrollment-bootstrap-'))
;(async () => { try {
  const outfile = join(outputRoot, 'enrollment_bootstrap.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/enrollment_bootstrap.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  const key = (usage) => ({ usage, algorithm: 'ed25519', keyId: `${usage}-key`,
    publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n-----END PUBLIC KEY-----\n' })
  const valid = { version: 1, managementUrl: 'https://console.example.test', tenantId: 'tenant-1',
    trustAnchorSha256: 'a'.repeat(64),
    signingKeys: [key('policy'), key('task'), key('uninstall')] }
  assert.equal(api.parseEnrollmentBootstrap(JSON.stringify(valid)).managementUrl, 'https://console.example.test')
  for (const url of ['http://console.example.test', 'https://user@console.example.test',
    'https://console.example.test/path', 'https://console.example.test/?x=1', 'https://console.example.test/#x']) {
    assert.throws(() => api.parseEnrollmentBootstrap(JSON.stringify({ ...valid, managementUrl: url })),
      /ENROLLMENT_(?:HTTPS_REQUIRED|BOOTSTRAP_INVALID)/u)
  }
  assert.throws(() => api.parseEnrollmentBootstrap('{"version":1,"version":1}'),
    /ENROLLMENT_BOOTSTRAP_DUPLICATE_KEY/u)
  assert.throws(() => api.parseEnrollmentBootstrap(JSON.stringify({ ...valid, unexpected: true })),
    /ENROLLMENT_BOOTSTRAP_FIELDS_INVALID/u)
  assert.equal(api.isTerminalEnrollmentError(new Error('ENROLLMENT_HTTP_401')), true)
  assert.equal(api.isTerminalEnrollmentError(new Error('ENROLLMENT_HTTP_410')), true)
  assert.equal(api.isTerminalEnrollmentError(new Error('ENROLLMENT_TIMEOUT')), false)
  assert.equal(api.isTerminalEnrollmentError(new Error('ENROLLMENT_HTTP_503')), false)
  const conflict = api.parseEnrollmentHttpError(409,
    Buffer.from(JSON.stringify({ error: 'ENROLLMENT_INSTALLATION_KEY_CONFLICT' })))
  assert.match(conflict.message, /^ENROLLMENT_TERMINAL_ENROLLMENT_INSTALLATION_KEY_CONFLICT$/u)
  assert.equal(api.isTerminalEnrollmentError(conflict), true)

  const runtimeOutfile = join(outputRoot, 'management_agent_runtime.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/management_agent_runtime.ts')], outfile: runtimeOutfile,
    bundle: true, platform: 'node', format: 'cjs', external: ['electron'], logLevel: 'silent' })
  const { ManagementAgentRuntime } = require(runtimeOutfile)
  const registration = { version: 1, tenantId: valid.tenantId, installId: 'install-1', deviceId: 'device-1',
    keyId: 'device-key', certificatePem: 'certificate', caCertificatePem: 'ca',
    certificateFingerprintSha256: 'c'.repeat(64), certificateExpiresAt: '2030-01-01T00:00:00.000Z',
    managementUrl: valid.managementUrl, enrolledAt: '2026-01-01T00:00:00.000Z',
    signingKeys: valid.signingKeys, serverTrustAnchorSha256: valid.trustAnchorSha256 }
  const transport = { request: async () => { throw new Error('transport should not be used') } }
  const callbacks = { applyPolicy: async () => {}, executeTask: async () => ({}),
    health: async () => ({ state: 'protected', policyGeneration: 0, payload: {} }) }
  async function exercise(name, existing, enroll) {
    const storageRoot = join(outputRoot, name)
    require('node:fs').mkdirSync(storageRoot, { recursive: true })
    const bootstrapPath = join(storageRoot, 'enrollment-bootstrap.json')
    writeFileSync(bootstrapPath, JSON.stringify(valid))
    const enrollment = { loadRegistration: () => existing, enroll }
    const runtime = new ManagementAgentRuntime({ agentVersion: '1.0.0.1', storageRoot,
      bootstrapPaths: [bootstrapPath], callbacks, enrollment, transport })
    return { runtime, bootstrapPath }
  }
  let fixture = await exercise('success', null, async () => registration)
  await fixture.runtime.ensureClient()
  assert.equal(existsSync(fixture.bootstrapPath), false, 'successful enrollment must delete bootstrap')
  fixture = await exercise('terminal', null, async () => { throw new Error('ENROLLMENT_TERMINAL_INSTALLATION_KEY_CONFLICT') })
  await assert.rejects(fixture.runtime.ensureClient(), /ENROLLMENT_TERMINAL_INSTALLATION_KEY_CONFLICT/u)
  assert.equal(existsSync(fixture.bootstrapPath), false, 'terminal enrollment failure must delete bootstrap')
  fixture = await exercise('retryable', null, async () => { throw new Error('ENROLLMENT_TIMEOUT') })
  await assert.rejects(fixture.runtime.ensureClient(), /ENROLLMENT_TIMEOUT/u)
  assert.equal(existsSync(fixture.bootstrapPath), true, 'retryable enrollment failure must retain bootstrap')
  fixture = await exercise('registered', registration, async () => { throw new Error('must not enroll') })
  writeFileSync(fixture.bootstrapPath, '{invalid')
  await fixture.runtime.ensureClient()
  assert.equal(existsSync(fixture.bootstrapPath), false, 'registered device must discard bootstrap without parsing it')
  console.log('Managed deployment package client contract passed.')
} finally { rmSync(outputRoot, { recursive: true, force: true }) } })().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
