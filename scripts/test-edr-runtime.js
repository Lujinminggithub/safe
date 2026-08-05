const { strict: assert } = require('assert')
const { existsSync, mkdtempSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-runtime-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = [
  'edr_types.ts',
  'edr_engine.ts',
  'edr_store.ts',
  'edr_runtime.ts',
].map((name) => join(electronRoot, 'main', 'modules', name))

function compileRuntime() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [
    compiler,
    '--target', 'ES2022',
    '--module', 'commonjs',
    '--moduleResolution', 'node',
    '--strict',
    '--skipLibCheck',
    '--outDir', outputRoot,
    ...sources,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR runtime compilation failed:\n${result.stdout}${result.stderr}`)
}

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-'))
  try {
    assert(existsSync(sources[2]), 'edr_store.ts is missing')
    assert(existsSync(sources[3]), 'edr_runtime.ts is missing')
    compileRuntime()
    const { EdrStore } = require(join(outputRoot, 'edr_store.js'))
    const { EdrRuntime } = require(join(outputRoot, 'edr_runtime.js'))
    const { createDefaultEdrPolicy } = require(join(outputRoot, 'edr_engine.js'))

    let snapshots = [{
      pid: 900,
      parentPid: 1,
      createTimeMs: 9_000,
      imagePath: 'C:\\Users\\Alice\\AppData\\Local\\Temp\\payload.exe',
      processName: 'payload.exe',
      available: true,
      errorCode: 0,
    }]
    const store = new EdrStore(storageRoot, 3)
    const runtime = new EdrRuntime({
      store,
      processProvider: () => snapshots,
      identityResolver: (pid, name, createTimeMs) => {
        assert.equal(createTimeMs, 9_000)
        return { signatureTrusted: false, publisher: '', sha256: 'a'.repeat(64) }
      },
      evaluateInitialSnapshot: true,
    })
    const processFindings = runtime.pollProcesses(10_000)
    assert(processFindings.some((item) => item.ruleId === 'EDR-PROC-001'), 'new process was not evaluated')
    assert.equal(runtime.pollProcesses(10_100).length, 0, 'unchanged snapshot was evaluated twice')

    runtime.ingestFileEvent({
      type: 'content_scan', processId: 900, processName: 'payload.exe',
      fileName: 'C:\\Users\\Alice\\secret.docx', action: 'blocked', direction: 'outbound', timestampMs: 11_000,
      details: { classification: 'Restricted' },
    })
    const networkFindings = runtime.ingestNetEvent({
      type: 'network_connect', processId: 900, processName: 'payload.exe',
      remoteAddress: '203.0.113.8', remotePort: 443, timestampMs: 11_100,
    })
    assert(networkFindings.some((item) => item.ruleId === 'EDR-EXFIL-001'), 'file/network correlation was not detected')

    const reloaded = new EdrRuntime({ store: new EdrStore(storageRoot, 3), processProvider: () => [] })
    assert(reloaded.getFindings().some((item) => item.ruleId === 'EDR-EXFIL-001'), 'journal findings did not survive restart')

    const policy = createDefaultEdrPolicy()
    policy.policyGeneration = 2
    runtime.setPolicy(policy)
    assert.equal(runtime.getPolicy().policyGeneration, 2)
    assert.throws(() => runtime.setPolicy(createDefaultEdrPolicy()), /ROLLBACK/)
    assert.equal(new EdrStore(storageRoot, 3).loadPolicy().policyGeneration, 2, 'policy was not atomically persisted')
    writeFileSync(join(storageRoot, 'policy.json'), '{broken', 'utf8')
    assert.equal(new EdrStore(storageRoot, 3).loadPolicy().policyGeneration, 2, 'valid backup did not recover corrupt primary policy')
    writeFileSync(join(storageRoot, 'policy.json'), JSON.stringify({ schemaVersion: 1, policyGeneration: 99, rules: [] }), 'utf8')
    assert.equal(new EdrStore(storageRoot, 3).loadPolicy().policyGeneration, 2, 'semantically invalid higher-generation policy displaced valid backup')
    writeFileSync(join(storageRoot, 'policy.backup.json'), '{broken', 'utf8')
    assert.throws(() => new EdrStore(storageRoot, 3).loadPolicy(), /EDR_POLICY_CORRUPT/)

    runtime.clearFindings()
    assert.equal(runtime.getFindings().length, 0)
    assert.equal(new EdrStore(storageRoot, 3).loadFindings().length, 0)

    const baselineStore = new EdrStore(join(storageRoot, 'baseline'), 3)
    const baselineRuntime = new EdrRuntime({
      store: baselineStore,
      processProvider: () => snapshots,
      identityResolver: () => ({ signatureTrusted: false }),
    })
    assert.equal(baselineRuntime.pollProcesses(20_000).length, 0, 'initial process inventory generated startup findings')
    snapshots = [...snapshots, {
      pid: 901, parentPid: 1, createTimeMs: 20_100,
      imagePath: 'C:\\Users\\Alice\\Downloads\\new.exe', processName: 'new.exe',
      available: true, errorCode: 0,
    }]
    assert(baselineRuntime.pollProcesses(20_100).some((item) => item.ruleId === 'EDR-PROC-001'), 'post-baseline process start was missed')

    const failingStore = {
      loadPolicy: () => undefined,
      loadFindings: () => [],
      appendFindings: () => { throw new Error('disk full') },
      savePolicy: () => {},
      clearFindings: () => {},
    }
    const resilientRuntime = new EdrRuntime({
      store: failingStore,
      processProvider: () => snapshots,
      identityResolver: () => ({ signatureTrusted: false }),
      evaluateInitialSnapshot: true,
    })
    const retained = resilientRuntime.pollProcesses(30_000)
    assert(retained.length > 0, 'persistence failure discarded in-memory findings')
    assert(resilientRuntime.getStatus().capabilities.some((item) => item.id === 'finding_store' && item.state === 'degraded'), 'persistence failure was not surfaced')

    const conflicting = runtime.getPolicy()
    conflicting.rules[0].enabled = !conflicting.rules[0].enabled
    assert.throws(() => runtime.setPolicy(conflicting), /GENERATION_CONFLICT/)
    process.stdout.write('EDR runtime tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
