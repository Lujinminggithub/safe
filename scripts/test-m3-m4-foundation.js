const { createServer } = require('http')
const { generateKeyPairSync, sign } = require('crypto')
const { mkdtempSync, mkdirSync, writeFileSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

function assert(condition, message) {
  if (!condition) throw new Error(message)
}

async function main() {
  const root = resolve(__dirname, '..')
  const electronRoot = join(root, 'src', 'electron')
  const compiledRoot = join(electronRoot, '.m3-m4-test-build')
  const compiledModule = createCompiledModuleResolver(compiledRoot, electronRoot)
  const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
  rmSync(compiledRoot, { recursive: true, force: true })
  const sources = ['policy_matrix.ts', 'policy_store.ts', 'policy_source.ts', 'edr_types.ts', 'edr_engine.ts']
    .map((name) => join(electronRoot, 'main', 'modules', name))
  const compilation = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--outDir', compiledRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (compilation.status !== 0) throw new Error(`M3/M4 test compilation failed:\n${compilation.stdout}${compilation.stderr}`)
  const temporaryRoot = mkdtempSync(join(tmpdir(), 'personalsafer-m3-m4-'))
  process.env.PS_USER_DATA_PATH = temporaryRoot

  const matrix = require(compiledModule('main/modules/policy_matrix.ts'))
  const identity = {
    available: true,
    processId: 42,
    processName: 'winword.exe',
    userSid: 'S-1-5-21-1000',
    groupSids: ['S-1-5-32-544'],
    sessionId: 2,
    integrityLevel: 'high',
    signatureTrusted: true,
    publisher: 'Microsoft Corporation',
    sha256: 'a'.repeat(64),
  }
  const rules = [{
    id: 'confidential-vmware',
    name: 'Confidential VMware outbound',
    enabled: true,
    priority: 100,
    subjects: { userSids: [identity.userSid], processNames: ['WINWORD.EXE'] },
    channels: ['vmware'],
    directions: ['outbound'],
    classifications: ['Confidential'],
    action: 'block',
  }]
  const blocked = matrix.evaluateUnifiedPolicy(rules, {
    channel: 'vmware', direction: 'outbound',
    classification: { label: 'Confidential', level: 3 }, identity,
  }, 'allow')
  assert(blocked.action === 'block' && blocked.ruleId === 'confidential-vmware', 'identity rule did not block')
  const unavailable = matrix.evaluateUnifiedPolicy(rules, {
    channel: 'vmware', direction: 'outbound',
    classification: { label: 'Confidential', level: 3 },
    identity: { available: false, processId: 42, processName: 'winword.exe', groupSids: [] },
  }, 'allow')
  assert(unavailable.action === 'allow', 'unavailable identity produced a false match')

  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  mkdirSync(join(temporaryRoot, 'config'), { recursive: true })
  const keyPath = join(temporaryRoot, 'config', 'center-public.pem')
  writeFileSync(keyPath, publicKey.export({ type: 'spki', format: 'pem' }))
  let responseEnvelope = null
  const server = createServer((_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' })
    response.end(JSON.stringify(responseEnvelope))
  })
  await new Promise((resolveReady) => server.listen(0, '127.0.0.1', resolveReady))
  const address = server.address()
  writeFileSync(join(temporaryRoot, 'config', 'policy-source.json'), JSON.stringify({
    version: 1,
    enabled: true,
    kind: 'central-http',
    url: `http://127.0.0.1:${address.port}/policy`,
    pollIntervalSeconds: 300,
    publicKeyPath: keyPath,
  }))

  const store = require(compiledModule('main/modules/policy_store.ts'))
  const source = require(compiledModule('main/modules/policy_source.ts'))
  const { createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))
  store.initializePolicyStore()
  const makeEnvelope = (generation, signatureOverride, edrGeneration = generation) => {
    const edrPolicy = createDefaultEdrPolicy()
    edrPolicy.policyGeneration = edrGeneration
    const envelope = {
      version: 1,
      policyGeneration: generation,
      issuedAt: new Date().toISOString(),
      policy: { policyGeneration: generation, unifiedRules: rules },
      edrPolicy,
      signature: '',
    }
    envelope.signature = signatureOverride || sign(null,
      source.policyEnvelopeCanonicalPayload(envelope), privateKey).toString('base64')
    return envelope
  }

  responseEnvelope = makeEnvelope(2)
  let status = await source.refreshPolicySource()
  assert(status.lastError === null && status.lastGeneration === 2, 'signed center policy was not accepted')
  assert(store.getPersistedPolicy().policyGeneration === 2, 'center policy generation was not persisted')
  const restored = source.restoreCachedPolicyFromSource()
  assert(restored.edrPolicy?.policyGeneration === 2, 'signed EDR policy was not restored from the verified cache')

  responseEnvelope = makeEnvelope(1)
  status = await source.refreshPolicySource()
  assert(String(status.lastError).startsWith('POLICY_ROLLBACK_REJECTED'), 'policy rollback was not rejected')
  assert(store.getPersistedPolicy().policyGeneration === 2, 'rollback changed the active policy')

  responseEnvelope = makeEnvelope(3, Buffer.alloc(64, 7).toString('base64'))
  status = await source.refreshPolicySource()
  assert(status.lastError === 'POLICY_SOURCE_SIGNATURE_INVALID', 'tampered policy signature was not rejected')
  assert(store.getPersistedPolicy().policyGeneration === 2, 'tampered policy changed the active policy')

  responseEnvelope = makeEnvelope(4, undefined, 5)
  status = await source.refreshPolicySource()
  assert(status.lastError === 'POLICY_SOURCE_EDR_GENERATION_MISMATCH', 'mismatched EDR policy generation was accepted')

  await new Promise((resolveClose) => server.close(resolveClose))
  rmSync(temporaryRoot, { recursive: true, force: true })
  rmSync(compiledRoot, { recursive: true, force: true })
  process.stdout.write('M3/M4 identity matrix and signed policy source gates passed.\n')
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exit(1)
})
