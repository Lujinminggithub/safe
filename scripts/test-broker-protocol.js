const net = require('net')
const { spawn } = require('child_process')
const { createHash, createHmac, randomBytes } = require('crypto')
const { existsSync, mkdtempSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { resolve } = require('path')

const pipe = `\\\\.\\pipe\\PersonalSafer\\Control-Test-${process.pid}`
const storageRoot = mkdtempSync(resolve(tmpdir(), 'personalsafer-broker-edr-'))
const authToken = randomBytes(32)
const authTokenPath = resolve(storageRoot, 'internal-auth.bin')
writeFileSync(authTokenPath, authToken)
let brokerDiagnostics = ''

function signRequest(request, options = {}) {
  const timestampMs = options.timestampMs ?? Date.now()
  const nonce = options.nonce ?? randomBytes(16).toString('hex')
  const paramsJson = JSON.stringify(request.params ?? null)
  const paramsDigest = createHash('sha256').update(paramsJson, 'utf8').digest('hex')
  const id = String(request.id)
  const method = String(request.method)
  const payload = [
    'broker-auth-v1', String(request.version),
    `${Buffer.byteLength(id, 'utf8')}:${id}`,
    `${Buffer.byteLength(method, 'utf8')}:${method}`,
    'service_internal', String(timestampMs), nonce, paramsDigest,
  ].join('\n')
  return {
    ...request,
    auth: {
      role: 'service_internal', timestampMs, nonce,
      signature: createHmac('sha256', options.token || authToken).update(payload, 'utf8').digest('hex'),
    },
  }
}

function serialized(request) {
  return JSON.stringify(request)
}

function request(line, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(pipe)
    let data = ''
    const timer = setTimeout(() => {
      socket.destroy()
      reject(new Error('broker response timeout'))
    }, timeoutMs)
    socket.setEncoding('utf8')
    socket.once('connect', () => socket.write(`${line}\n`))
    socket.on('data', (chunk) => {
      data += chunk
      if (!data.includes('\n')) return
      clearTimeout(timer)
      socket.destroy()
      resolve(JSON.parse(data.slice(0, data.indexOf('\n'))))
    })
    socket.once('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
  })
}

function openAndResetPipe() {
  return new Promise((resolveReset, reject) => {
    const socket = net.createConnection(pipe)
    socket.once('connect', () => {
      socket.destroy()
      resolveReset()
    })
    socket.once('error', reject)
  })
}

async function waitForBroker(timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      return await request(JSON.stringify({ version: 1, id: 'startup-summary', method: 'agent.summary' }), 750)
    } catch (error) {
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 150))
    }
  }
  throw new Error('development broker did not create its control pipe')
}

async function ensureBroker() {
  try {
    await request(JSON.stringify({ version: 1, id: 'existing-summary', method: 'agent.summary' }), 750)
    return null
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ECONNREFUSED') throw error
  }

  const electronRoot = resolve(__dirname, '..', 'src', 'electron')
  const electronExe = resolve(electronRoot, 'node_modules', 'electron', 'dist', 'electron.exe')
  const brokerEntry = resolve(electronRoot, 'dist-electron', 'main', 'broker_entry.js')
  if (!existsSync(electronExe)) throw new Error(`Electron runtime not found: ${electronExe}`)
  if (!existsSync(brokerEntry)) throw new Error(`Built broker entry not found: ${brokerEntry}`)

  const child = spawn(electronExe, [brokerEntry], {
    cwd: electronRoot,
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: '1',
      PS_SYSTEM_BROKER: '1',
      PS_BROKER_PIPE_PATH: pipe,
      PS_EDR_STORAGE_ROOT: storageRoot,
      PS_POLICY_STORAGE_ROOT: resolve(storageRoot, 'policy'),
      PS_BROKER_AUTH_TOKEN_PATH: authTokenPath,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  child.stdout?.on('data', (chunk) => { brokerDiagnostics += chunk.toString() })
  child.stderr?.on('data', (chunk) => { brokerDiagnostics += chunk.toString() })
  child.once('error', () => {})
  try {
    await waitForBroker()
  } catch (error) {
    throw new Error(`${error.message}; brokerExit=${child.exitCode}; output=${brokerDiagnostics.trim()}`)
  }
  return child
}

async function main() {
  const ownedBroker = await ensureBroker()

  try {
  await openAndResetPipe()
  await new Promise((resolveDelay) => setTimeout(resolveDelay, 100))
  const summary = await request(JSON.stringify({ version: 1, id: 'fuzz-summary', method: 'agent.summary' }))
  if (!summary.success || summary.id !== 'fuzz-summary') throw new Error('agent summary request failed')
  const events = await request(JSON.stringify({ version: 1, id: 'fuzz-events', method: 'agent.events' }))
  if (!events.success || !Array.isArray(events.result)) throw new Error('agent events request failed')

  const forbiddenMethods = [
    ['driver.load'], ['driver.unload'], ['policy.set', { policy: {} }], ['policy.refresh'],
    ['quarantine.set', { config: {} }], ['protection.unlock', { ttlSeconds: 120 }],
    ['protection.relock'], ['file.submitVerdict', { verdict: {} }], ['service.shutdown'],
    ['edr.response.execute', { action: 'isolate_network' }], ['edr.findings.clear'],
  ]
  for (const [method, params] of forbiddenMethods) {
    const denied = await request(JSON.stringify({ version: 1, id: `raw-${method}`, method, params }))
    if (denied.success || denied.error !== 'BROKER_FORBIDDEN') {
      throw new Error(`${method} bypassed raw-client authorization: ${JSON.stringify(denied)}`)
    }
  }

  const edrStatusRequest = signRequest({ version: 1, id: 'edr-status', method: 'edr.status' })
  const edrStatus = await request(serialized(edrStatusRequest))
  if (!edrStatus.success || edrStatus.result?.schemaVersion !== 1 || !Array.isArray(edrStatus.result?.capabilities)) {
    throw new Error(`EDR status request failed: ${JSON.stringify(edrStatus)}`)
  }
  if (!edrStatus.result.capabilities.some((item) => item.id === 'event_transport')) {
    throw new Error('EDR status omitted event_transport capability')
  }
  const edrPolicy = await request(serialized(signRequest({ version: 1, id: 'edr-policy', method: 'edr.policy.get' })))
  if (!edrPolicy.success || edrPolicy.result?.schemaVersion !== 1) throw new Error('EDR policy request failed')
  const edrPolicyMutation = await request(serialized(signRequest({ version: 1, id: 'edr-policy-set', method: 'edr.policy.set', params: { policy: edrPolicy.result } })))
  if (edrPolicyMutation.success || edrPolicyMutation.error !== 'BROKER_METHOD_NOT_ALLOWED') throw new Error('EDR policy mutation remained exposed')
  const edrClear = await request(serialized(signRequest({ version: 1, id: 'edr-clear', method: 'edr.findings.clear' })))
  if (edrClear.success || edrClear.error !== 'BROKER_METHOD_NOT_ALLOWED') throw new Error('EDR finding deletion remained exposed')

  const malformed = await request('{not-json')
  if (malformed.success || malformed.error !== 'INVALID_JSON') throw new Error('malformed JSON was accepted')

  const wrongVersion = await request(JSON.stringify({ version: 999, id: 'wrong-version', method: 'agent.summary' }))
  if (wrongVersion.success || wrongVersion.error !== 'BROKER_PROTOCOL_MISMATCH') {
    throw new Error('wrong protocol version was accepted')
  }

  const unknownMethod = await request(JSON.stringify({ version: 1, id: 'unknown-method', method: 'not.allowed' }))
  if (unknownMethod.success || unknownMethod.error !== 'BROKER_FORBIDDEN') {
    throw new Error('unauthenticated unknown broker method did not fail closed')
  }

  const authenticatedUnknown = await request(serialized(signRequest({ version: 1, id: 'authenticated-unknown', method: 'not.allowed' })))
  if (authenticatedUnknown.success || authenticatedUnknown.error !== 'BROKER_METHOD_NOT_ALLOWED') {
    throw new Error('authenticated unknown broker method bypassed method allowlist')
  }

  const wrongTokenRequest = signRequest(
    { version: 1, id: 'wrong-token', method: 'health' }, { token: randomBytes(32) },
  )
  const wrongToken = await request(serialized(wrongTokenRequest))
  if (wrongToken.success || wrongToken.error !== 'BROKER_FORBIDDEN') throw new Error('wrong auth token was accepted')

  const expired = await request(serialized(signRequest(
    { version: 1, id: 'expired', method: 'health' }, { timestampMs: Date.now() - 60_001 },
  )))
  if (expired.success || expired.error !== 'BROKER_FORBIDDEN') throw new Error('expired auth was accepted')

  const replayRequest = signRequest(
    { version: 1, id: 'replay', method: 'health' }, { nonce: '1234567890abcdef1234567890abcdef' },
  )
  const replayFirst = await request(serialized(replayRequest))
  const replaySecond = await request(serialized(replayRequest))
  if (!replayFirst.success || replaySecond.success || replaySecond.error !== 'BROKER_FORBIDDEN') {
    throw new Error('nonce replay protection failed')
  }
  const rejectedResponses = JSON.stringify([wrongToken, expired, replaySecond])
  for (const secret of [
    authToken.toString('hex'), wrongTokenRequest.auth.signature,
    replayRequest.auth.signature, replayRequest.auth.nonce,
  ]) {
    if (rejectedResponses.includes(secret) || brokerDiagnostics.includes(secret)) {
      throw new Error('broker authentication material leaked into a response or log')
    }
  }
  process.stdout.write('Broker protocol fuzz smoke test passed.\n')
  } finally {
    if (ownedBroker) {
      try {
        await request(serialized(signRequest({ version: 1, id: 'test-shutdown', method: 'service.shutdown' })), 1500)
      } catch (error) {
        // The pipe may close before the response is flushed during shutdown.
      }
      await Promise.race([
        new Promise((resolveExit) => ownedBroker.once('exit', resolveExit)),
        new Promise((resolveDelay) => setTimeout(resolveDelay, 2000)),
      ])
      if (ownedBroker.exitCode === null) ownedBroker.kill()
    }
    rmSync(storageRoot, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
