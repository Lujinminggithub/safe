const assert = require('assert/strict')
const { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.broker-authorization-test-build')
const node = process.execPath

rmSync(outputRoot, { recursive: true, force: true })
const compile = spawnSync(node, [
  join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc'),
  '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node', '--esModuleInterop',
  '--strict', '--skipLibCheck', '--types', 'node', '--outDir', outputRoot,
  join(electronRoot, 'main', 'modules', 'broker_protocol.ts'),
  join(electronRoot, 'main', 'modules', 'broker_authorization.ts'),
], { cwd: electronRoot, encoding: 'utf8' })
if (compile.status !== 0) {
  throw new Error(`Broker authorization contract compilation failed:\n${compile.stdout}${compile.stderr}`)
}

const authorization = require(join(outputRoot, 'broker_authorization.js'))

async function main() {
  const token = Buffer.alloc(32, 0x5a)
  let now = 1_780_000_000_000
  const authorizer = new authorization.BrokerAuthorizer(token, { now: () => now })

  const readonlyDispatches = []
  for (const method of ['agent.summary', 'agent.events']) {
    const request = { version: 1, id: `readonly-${method}`, method }
    const result = await authorization.authorizeAndDispatch(request, authorizer, async (value, role) => {
      readonlyDispatches.push({ method: value.method, role })
      return 'ok'
    })
    assert.equal(result, 'ok')
  }
  assert.deepEqual(readonlyDispatches.map((item) => item.role), ['ui_readonly', 'ui_readonly'])

  const privilegedMethods = [
    'driver.load', 'driver.unload', 'policy.set', 'policy.refresh', 'quarantine.set',
    'protection.unlock', 'protection.relock', 'file.submitVerdict', 'service.shutdown',
    'edr.response.execute', 'edr.findings.clear',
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
  const installer = readFileSync(join(root, 'src', 'electron', 'build', 'install-broker-service.ps1'), 'utf8')
  assert(installer.includes('"method":"agent.summary"'), 'installer readiness probe requires privileged health access')
  assert(!installer.includes('"method":"health"'), 'raw installer health probe exposes internal broker state')
  assert(/Invoke-Sc @\('failure',[\s\S]*Invoke-Sc @\('failureflag', \$serviceName, '1'\)/.test(installer),
    'SCM recovery actions are not enabled for non-crash service failures')

  process.stdout.write('Broker authorization contract tests passed.\n')
}

main().finally(() => rmSync(outputRoot, { recursive: true, force: true })).catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
