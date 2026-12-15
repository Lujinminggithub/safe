const assert = require('assert/strict')
const { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.broker-authorization-test-build')
const node = process.execPath
const dependencyRoot = join(root, 'src', 'electron', 'node_modules', '.pnpm')
const typescriptCompiler = join(dependencyRoot, 'typescript@5.9.3', 'node_modules', 'typescript', 'bin', 'tsc')
const typeRoots = join(dependencyRoot, '@types+node@20.19.43', 'node_modules', '@types')

rmSync(outputRoot, { recursive: true, force: true })
const compile = spawnSync(node, [
  typescriptCompiler,
  '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node', '--esModuleInterop',
  '--strict', '--skipLibCheck', '--types', 'node', '--typeRoots', typeRoots, '--outDir', outputRoot,
  join(electronRoot, 'main', 'modules', 'broker_protocol.ts'),
  join(electronRoot, 'main', 'modules', 'broker_authorization.ts'),
], { cwd: electronRoot, encoding: 'utf8' })
if (compile.status !== 0) {
  throw new Error(`Broker authorization contract compilation failed:\n${compile.stdout}${compile.stderr}`)
}

const authorization = require(join(outputRoot, 'broker_authorization.js'))

async function main() {
  const token = Buffer.alloc(32, 0x5a)
  const maintenanceToken = Buffer.alloc(32, 0x7b)
  let now = 1_780_000_000_000
  const authorizer = new authorization.BrokerAuthorizer(token, { now: () => now, maintenanceToken })

  const readonlyDispatches = []
  for (const method of ['agent.summary', 'agent.events', 'community.rules.status', 'malware.scan.findings']) {
    const request = { version: 1, id: `readonly-${method}`, method }
    const result = await authorization.authorizeAndDispatch(request, authorizer, async (value, role) => {
      readonlyDispatches.push({ method: value.method, role })
      return 'ok'
    })
    assert.equal(result, 'ok')
  }
  assert.deepEqual(readonlyDispatches.map((item) => item.role),
    ['ui_readonly', 'ui_readonly', 'ui_readonly', 'ui_readonly'])
  for (const method of ['malware.finding.review', 'malware.quarantine.restore', 'malware.quarantine.purge']) {
    assert.equal(authorization.isBrokerMethodAllowed('ui_readonly', method), true, `${method} is unavailable to the UI`)
  }

  const privilegedMethods = [
    'driver.load', 'driver.unload', 'policy.set', 'policy.refresh', 'quarantine.set',
    'protection.unlock', 'protection.relock', 'file.submitVerdict', 'service.shutdown',
    'edr.response.execute', 'edr.findings.clear', 'community.rules.activate',
  ]
  let sideEffects = 0
  for (const method of privilegedMethods) {
    await assert.rejects(
      () => authorization.authorizeAndDispatch(
        { version: 1, id: `raw-${method}`, method, params: { marker: 'must-not-run' } },
        authorizer,
        async () => { sideEffects++; return 'unexpected' },
      ),
      (error) => error?.message === 'BROKER_FORBIDDEN',
      `${method} was not rejected before dispatch`,
    )
  }
  assert.equal(sideEffects, 0, 'an unauthenticated request reached a side-effect handler')

  const validRequest = { version: 1, id: 'valid-internal', method: 'driver.load', params: { force: false } }
  validRequest.auth = authorization.createBrokerRequestAuth(validRequest, token, {
    nowMs: now,
    nonce: '00112233445566778899aabbccddeeff',
  })
  assert.equal(await authorization.authorizeAndDispatch(validRequest, authorizer, async (_request, role) => {
    assert.equal(role, 'service_internal')
    sideEffects++
    return 'loaded'
  }), 'loaded')
  assert.equal(sideEffects, 1)

  for (const method of ['maintenance.uninstall.redeem', 'maintenance.uninstall.verifyOffline',
    'maintenance.uninstall.consume']) {
    const serviceRequest = { version: 1, id: `service-${method}`, method, params: {} }
    serviceRequest.auth = authorization.createBrokerRequestAuth(serviceRequest, token, {
      nowMs: now, nonce: Buffer.from(method).toString('hex').padEnd(32, '0').slice(0, 32),
    })
    await assert.rejects(
      () => authorization.authorizeAndDispatch(serviceRequest, authorizer, async () => { sideEffects++ }),
      (error) => error?.message === 'BROKER_FORBIDDEN',
      `${method} accepted the general service_internal credential`,
    )
  }
  const maintenanceRequest = { version: 1, id: 'maintenance-redeem',
    method: 'maintenance.uninstall.redeem', params: { code: '12345678' } }
  maintenanceRequest.auth = authorization.createMaintenanceHostRequestAuth(maintenanceRequest, maintenanceToken, {
    nowMs: now, nonce: '2233445566778899aabbccddeeff0011',
  })
  assert.equal(await authorization.authorizeAndDispatch(maintenanceRequest, authorizer, async (_request, role) => {
    assert.equal(role, 'maintenance_host')
    return 'authorized'
  }), 'authorized')
  const maintenanceCrossRole = { version: 1, id: 'maintenance-driver', method: 'driver.load' }
  maintenanceCrossRole.auth = authorization.createMaintenanceHostRequestAuth(maintenanceCrossRole, maintenanceToken, {
    nowMs: now, nonce: '33445566778899aabbccddeeff001122',
  })
  await assert.rejects(
    () => authorization.authorizeAndDispatch(maintenanceCrossRole, authorizer, async () => { sideEffects++ }),
    (error) => error?.message === 'BROKER_FORBIDDEN',
    'maintenance_host credential escaped into general service methods',
  )
  const crossedToken = { version: 1, id: 'crossed-token', method: 'maintenance.uninstall.consume' }
  crossedToken.auth = authorization.createMaintenanceHostRequestAuth(crossedToken, token, {
    nowMs: now, nonce: '445566778899aabbccddeeff00112233',
  })
  await assert.rejects(
    () => authorization.authorizeAndDispatch(crossedToken, authorizer, async () => { sideEffects++ }),
    (error) => error?.message === 'BROKER_FORBIDDEN',
    'service token authenticated as maintenance_host',
  )

  const knownRequest = {
    version: 1, id: 'native-contract', method: 'protection.unlock', params: { ttlSeconds: 120 },
  }
  const knownAuth = authorization.createBrokerRequestAuth(
    knownRequest, Buffer.from([...Array(32).keys()]), {
      nowMs: 1_780_000_000_000,
      nonce: '00112233445566778899aabbccddeeff',
    },
  )
  assert.equal(knownAuth.signature, 'de5a16570f24cbcaf064f91a960aaeaa0176522e71f78b4a302a31f534e0e174',
    'TypeScript broker auth canonical known-answer changed')

  await assert.rejects(
    () => authorization.authorizeAndDispatch(validRequest, authorizer, async () => { sideEffects++; }),
    (error) => error?.message === 'BROKER_FORBIDDEN' && error?.cause?.message === 'BROKER_AUTH_REPLAY',
    'replayed nonce was accepted',
  )
  assert.equal(sideEffects, 1)

  const boundaryStart = 1_790_000_000_000
  let boundaryNow = boundaryStart
  const boundaryAuthorizer = new authorization.BrokerAuthorizer(token, { now: () => boundaryNow })
  const futureRequest = { version: 1, id: 'future-boundary', method: 'driver.load' }
  futureRequest.auth = authorization.createBrokerRequestAuth(futureRequest, token, {
    nowMs: boundaryStart + authorization.BROKER_AUTH_WINDOW_MS,
    nonce: 'abcdefabcdefabcdefabcdefabcdefab',
  })
  let boundaryDispatches = 0
  await authorization.authorizeAndDispatch(futureRequest, boundaryAuthorizer, async () => {
    boundaryDispatches++
    return 'accepted-once'
  })
  boundaryNow = boundaryStart + authorization.BROKER_AUTH_WINDOW_MS + 1
  await assert.rejects(
    () => authorization.authorizeAndDispatch(futureRequest, boundaryAuthorizer, async () => {
      boundaryDispatches++
    }),
    (error) => error?.message === 'BROKER_FORBIDDEN' && error?.cause?.message === 'BROKER_AUTH_REPLAY',
    'future-dated authentication was replayed after its first-observation nonce window',
  )
  assert.equal(boundaryDispatches, 1, 'future-dated replay reached dispatch twice')

  const wrongTokenRequest = { version: 1, id: 'wrong-token', method: 'policy.set', params: { policy: {} } }
  wrongTokenRequest.auth = authorization.createBrokerRequestAuth(wrongTokenRequest, Buffer.alloc(32, 0x33), {
    nowMs: now,
    nonce: '11112222333344445555666677778888',
  })
  await assert.rejects(
    () => authorization.authorizeAndDispatch(wrongTokenRequest, authorizer, async () => { sideEffects++ }),
    (error) => error?.message === 'BROKER_FORBIDDEN',
    'wrong token was accepted',
  )

  const expiredRequest = { version: 1, id: 'expired', method: 'service.shutdown' }
  expiredRequest.auth = authorization.createBrokerRequestAuth(expiredRequest, token, {
    nowMs: now - authorization.BROKER_AUTH_WINDOW_MS - 1,
    nonce: '99990000111122223333444455556666',
  })
  await assert.rejects(
    () => authorization.authorizeAndDispatch(expiredRequest, authorizer, async () => { sideEffects++ }),
    (error) => error?.message === 'BROKER_FORBIDDEN' && error?.cause?.message === 'BROKER_AUTH_EXPIRED',
    'expired authentication was accepted',
  )
  assert.equal(sideEffects, 1)

  const roleSpoof = {
    version: 1, id: 'role-spoof', method: 'driver.unload',
    role: 'service_internal', pid: 4, isSystem: true,
  }
  await assert.rejects(
    () => authorization.authorizeAndDispatch(roleSpoof, authorizer, async () => { sideEffects++ }),
    (error) => error?.message === 'BROKER_FORBIDDEN',
    'self-reported role/PID/SYSTEM state was trusted',
  )

  const tempRoot = mkdtempSync(join(tmpdir(), 'broker-auth-token-'))
  try {
    const tokenPath = join(tempRoot, 'internal-auth.bin')
    writeFileSync(tokenPath, token)
    assert.deepEqual(authorization.loadBrokerAuthToken(tokenPath), token)
    writeFileSync(tokenPath, Buffer.alloc(31))
    assert.equal(authorization.loadBrokerAuthToken(tokenPath), null, 'short token was accepted')
  } finally {
    rmSync(tempRoot, { recursive: true, force: true })
  }

  const nativePath = join(root, 'src', 'native', 'src', 'broker', 'service_main.cpp')
  assert(existsSync(nativePath), 'native service host source is missing')
  const native = readFileSync(nativePath, 'utf8')
  for (const tokenText of [
    'BCryptGenRandom', 'ConvertStringSecurityDescriptorToSecurityDescriptorW',
    'D:P(A;;FA;;;SY)(A;;FR;;;BA)', 'MOVEFILE_REPLACE_EXISTING', 'MOVEFILE_WRITE_THROUGH',
    'PS_BROKER_AUTH_TOKEN_PATH', 'service_internal', 'timestampMs', 'nonce', 'signature',
    'CreateJobObjectW', 'JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE', 'SetInformationJobObject',
    'AssignProcessToJobObject', 'CREATE_SUSPENDED', 'ResumeThread',
    'GetNamedPipeServerProcessId', 'EvaluateBrokerPipeReadiness',
    'ResolveServiceExitCode',
  ]) assert(native.includes(tokenText), `native broker auth contract is missing ${tokenText}`)
  assert(/AssignProcessToJobObject[\s\S]*TerminateProcess[\s\S]*WaitForSingleObject/.test(native),
    'job assignment failure does not terminate and reap the suspended broker child')
  assert(/CreateProcessW\([\s\S]*FALSE,[\s\S]*CREATE_SUSPENDED/.test(native),
    'broker child can inherit the job handle or run before job assignment')
  assert(/GetNamedPipeServerProcessId[\s\S]*serverProcessId != g_childProcessId/.test(native),
    'pipe readiness does not bind the server PID to this service-start child')
  const shutdownRequest = native.slice(
    native.indexOf('void RequestBrokerShutdown()'), native.indexOf('void StopBrokerChild()'))
  assert(!shutdownRequest.includes('FlushFileBuffers'),
    'broker shutdown can block the SCM service thread indefinitely while flushing the pipe')
  assert(/Broker service stop timed out; terminating service host[\s\S]*TerminateProcess\(serviceProcess/.test(native),
    'maintenance cannot recover a broker service stuck in STOP_PENDING')
  assert(!/LogServiceMessage\([^;]*(?:token|signature)/i.test(native), 'native service may log broker credentials')
  const nativeBroker = join(root, 'src', 'native', 'build', 'Release', 'PersonalSaferBroker.exe')
  assert(existsSync(nativeBroker), 'built native broker is unavailable for the auth known-answer test')
  const nativeAuthContract = spawnSync(nativeBroker, ['--broker-auth-contract-test'], {
    encoding: 'utf8', windowsHide: true,
  })
  assert.equal(nativeAuthContract.status, 0,
    `native/TypeScript broker auth canonical forms differ (exit=${nativeAuthContract.status})`)
  assert.equal(nativeAuthContract.stdout, '', 'native auth contract test exposed authentication material')
  assert.equal(nativeAuthContract.stderr, '', 'native auth contract test exposed diagnostics')
  const nativeMaintenanceContract = spawnSync(nativeBroker, ['--authorize-uninstall-contract-test'], {
    encoding: 'utf8', windowsHide: true,
  })
  assert.equal(nativeMaintenanceContract.status, 0,
    `native maintenance authorization flow contract failed (exit=${nativeMaintenanceContract.status})`)
  assert.equal(nativeMaintenanceContract.stdout, '',
    'native maintenance authorization contract exposed its maintenance handle or authentication material')
  assert.equal(nativeMaintenanceContract.stderr, '',
    'native maintenance authorization contract exposed diagnostics')
  const installer = readFileSync(join(root, 'src', 'electron', 'build', 'install-broker-service.ps1'), 'utf8')
  assert(installer.includes('"method":"agent.summary"'), 'installer readiness probe requires privileged health access')
  assert(!installer.includes('"method":"health"'), 'raw installer health probe exposes internal broker state')
  assert(/Invoke-Sc @\('failure',[\s\S]*Invoke-Sc @\('failureflag', \$serviceName, '1'\)/.test(installer),
    'SCM recovery actions are not enabled for non-crash service failures')
  assert(installer.includes('Final broker service query:'),
    'installer failure output omits the final SCM service state')
  assert(installer.includes('Broker service log tail:'),
    'installer failure output omits the broker service log tail')
  assert(installer.includes('Get-Content -LiteralPath $brokerServiceLog -Tail 40'),
    'installer broker diagnostics are not bounded to a log tail')
  assert(installer.includes('ReadLineAsync()'),
    'installer health response can block indefinitely on a connected but uninitialized broker')
  assert(installer.includes('Wait(15000)'),
    'installer health response has no bounded wait')
  const nsisInstaller = readFileSync(join(root, 'src', 'electron', 'build', 'installer.nsh'), 'utf8')
  assert(!nsisInstaller.includes('--authorize-upgrade'),
    'simple replacement install still invokes the retired trusted-upgrade protocol')
  assert(nsisInstaller.includes(
    "ExecWait '\"$PLUGINSDIR\\PersonalSaferCurrentUninstaller.exe\" _?=$R0' $R5"),
  'replacement install does not use the packaged interactive authorized uninstaller')
  assert(!nsisInstaller.includes('--maintenance-stop'),
    'legacy unauthenticated maintenance-stop path remains in the installer')

  const brokerSource = readFileSync(join(root, 'src', 'electron', 'main', 'modules', 'system_broker.ts'), 'utf8')
  const redeemHandler = brokerSource.slice(
    brokerSource.indexOf("case 'maintenance.uninstall.redeem'"),
    brokerSource.indexOf("case 'maintenance.uninstall.verifyOffline'"))
  assert(redeemHandler.indexOf('requireUninstallAuthorizationVerifier()') <
    redeemHandler.indexOf('redeemManagedUninstallAuthorization('),
  'online code can be consumed before local identity and replay storage are ready')
  const startup = brokerSource.slice(brokerSource.indexOf('export async function startSystemBroker'))
  const listenIndex = startup.indexOf('server.listen(BROKER_PIPE_PATH)')
  const scheduleIndex = startup.indexOf('scheduleBrokerRuntimeInitialization(packaged)')
  assert(listenIndex >= 0 && scheduleIndex > listenIndex,
    'packaged broker control pipe is still gated behind runtime initialization')
  assert(brokerSource.includes('const BROKER_RUNTIME_INITIALIZATION_DELAY_MS = 5_000'),
    'packaged broker does not preserve a bounded control-plane readiness window')
  assert(brokerSource.includes('const MANAGED_STORAGE_ACL_TIMEOUT_MS = 10_000'),
    'managed storage ACL initialization has no hard timeout')
  const managedStorage = brokerSource.slice(
    brokerSource.indexOf('async function initializeManagedStorage'),
    brokerSource.indexOf('function probeManagedStorage'))
  assert(managedStorage.includes('await runManagedStorageAcl('),
    'managed storage ACL initialization still blocks the broker event loop')
  assert(!managedStorage.includes("'/T'"),
    'broker startup still recursively rewrites the complete EDR history ACL')
  const coreStorage = brokerSource.slice(
    brokerSource.indexOf('async function initializeCoreStorage'),
    brokerSource.indexOf('async function initializeManagedStorage'))
  assert(coreStorage.includes("join(dataRoot, 'config')") && coreStorage.includes("join(quarantineRoot, 'Blocked')"),
    'driver policy and quarantine storage are not hardened independently from EDR history')
  assert(brokerSource.includes("'agent.summary', 'agent.events', 'malware.scan.tasks', 'malware.scan.findings', 'service.shutdown'") &&
    brokerSource.includes("'maintenance.uninstall.redeem', 'maintenance.uninstall.verifyOffline'") &&
    brokerSource.includes("'maintenance.uninstall.consume'"),
    'read-only and maintenance authorization methods are unavailable while the broker initializes')
  assert(brokerSource.includes('readFindings: (limit) => edrRuntime?.getFindings(limit) || []'),
    'agent event reads fail instead of returning an empty initializing snapshot')
  assert(/setTimeout\(\s*\(\) => void initializeBrokerRuntime\(packaged\)/.test(brokerSource),
    'broker runtime initialization is not deferred until after control pipe readiness')
  assert(/async function initializeBrokerRuntime[\s\S]*initializePolicyStore\(\)[\s\S]*startEdrRuntime\(edrStorageRoot, eventStorageRoot\)/.test(brokerSource),
    'deferred broker runtime initializer omits policy or EDR startup')
  const runtimeInitialization = brokerSource.slice(
    brokerSource.indexOf('async function initializeBrokerRuntime'),
    brokerSource.indexOf('function scheduleBrokerRuntimeInitialization'))
  assert(runtimeInitialization.indexOf('stage=driver-restore') < runtimeInitialization.indexOf('stage=edr-runtime'),
    'core driver protection is still gated behind optional EDR runtime initialization')
  assert(runtimeInitialization.indexOf('stage=driver-restore') < runtimeInitialization.indexOf('stage=managed-storage'),
    'core driver protection is still gated behind EDR history ACL initialization')
  assert(runtimeInitialization.includes('await loadAndRestore(true,'),
    'broker startup does not restore the driver with the cached kernel EDR policy')
  assert(runtimeInitialization.includes('EDR runtime initialization degraded; driver protection remains active'),
    'EDR initialization failure still tears down core driver protection')
  assert(brokerSource.includes('isAddonLoaded() ? getAddon()?.dlp?.kernel_comm?.getConnectionState?.() || null : null'),
    'startup agent summary can trigger native addon loading before broker initialization')

  const interactiveMain = readFileSync(join(root, 'src', 'electron', 'main', 'index.ts'), 'utf8')
  assert(interactiveMain.includes("error?.message === 'BROKER_RUNTIME_INITIALIZING'"),
    'interactive driver autoload does not retry while the broker runtime initializes')
  assert(interactiveMain.includes('DRIVER_AUTOLOAD_MAX_ATTEMPTS = 12'),
    'interactive driver autoload retry window is not bounded')

  process.stdout.write('Broker authorization contract tests passed.\n')
}

main().finally(() => rmSync(outputRoot, { recursive: true, force: true })).catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
