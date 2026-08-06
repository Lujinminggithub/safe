const net = require('net')
const { spawn } = require('child_process')
const { existsSync, mkdtempSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { resolve } = require('path')

const pipe = `\\\\.\\pipe\\PersonalSafer\\Control-Test-${process.pid}`
const storageRoot = mkdtempSync(resolve(tmpdir(), 'personalsafer-broker-edr-'))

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
      return await request(JSON.stringify({ version: 1, id: 'startup-health', method: 'health' }), 750)
    } catch (error) {
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 150))
    }
  }
  throw new Error('development broker did not create its control pipe')
}

async function ensureBroker() {
  try {
    await request(JSON.stringify({ version: 1, id: 'existing-health', method: 'health' }), 750)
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
    },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  let diagnostics = ''
  child.stdout?.on('data', (chunk) => { diagnostics += chunk.toString() })
  child.stderr?.on('data', (chunk) => { diagnostics += chunk.toString() })
  child.once('error', () => {})
  try {
    await waitForBroker()
  } catch (error) {
    throw new Error(`${error.message}; brokerExit=${child.exitCode}; output=${diagnostics.trim()}`)
  }
  return child
}

async function main() {
  const ownedBroker = await ensureBroker()

  try {
  await openAndResetPipe()
  await new Promise((resolveDelay) => setTimeout(resolveDelay, 100))
  const health = await request(JSON.stringify({ version: 1, id: 'fuzz-health', method: 'health' }))
  if (!health.success || health.id !== 'fuzz-health') throw new Error('health request failed')

  const edrStatus = await request(JSON.stringify({ version: 1, id: 'edr-status', method: 'edr.status' }))
  if (!edrStatus.success || edrStatus.result?.schemaVersion !== 1 || !Array.isArray(edrStatus.result?.capabilities)) {
    throw new Error(`EDR status request failed: ${JSON.stringify(edrStatus)}`)
  }
  if (!edrStatus.result.capabilities.some((item) => item.id === 'event_transport')) {
    throw new Error('EDR status omitted event_transport capability')
  }
  const edrPolicy = await request(JSON.stringify({ version: 1, id: 'edr-policy', method: 'edr.policy.get' }))
  if (!edrPolicy.success || edrPolicy.result?.schemaVersion !== 1) throw new Error('EDR policy request failed')
  const edrPolicyMutation = await request(JSON.stringify({ version: 1, id: 'edr-policy-set', method: 'edr.policy.set', params: { policy: edrPolicy.result } }))
  if (edrPolicyMutation.success || edrPolicyMutation.error !== 'BROKER_METHOD_NOT_ALLOWED') throw new Error('EDR policy mutation remained exposed')
  const edrClear = await request(JSON.stringify({ version: 1, id: 'edr-clear', method: 'edr.findings.clear' }))
  if (edrClear.success || edrClear.error !== 'BROKER_METHOD_NOT_ALLOWED') throw new Error('EDR finding deletion remained exposed')

  const malformed = await request('{not-json')
  if (malformed.success || malformed.error !== 'INVALID_JSON') throw new Error('malformed JSON was accepted')

  const wrongVersion = await request(JSON.stringify({ version: 999, id: 'wrong-version', method: 'health' }))
  if (wrongVersion.success || wrongVersion.error !== 'BROKER_PROTOCOL_MISMATCH') {
    throw new Error('wrong protocol version was accepted')
  }

  const unknownMethod = await request(JSON.stringify({ version: 1, id: 'unknown-method', method: 'not.allowed' }))
  if (unknownMethod.success || unknownMethod.error !== 'BROKER_METHOD_NOT_ALLOWED') {
    throw new Error('unknown broker method was accepted')
  }
  process.stdout.write('Broker protocol fuzz smoke test passed.\n')
  } finally {
    if (ownedBroker) {
      try {
        await request(JSON.stringify({ version: 1, id: 'test-shutdown', method: 'service.shutdown' }), 1500)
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
