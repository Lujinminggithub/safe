const { strict: assert } = require('assert')
const { mkdtempSync, readFileSync, rmSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-kernel-policy-readback-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['mock_data.ts', 'policy_matrix.ts', 'runtime.ts', 'policy_store.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR kernel policy readback compilation failed:\n${result.stdout}${result.stderr}`)
}

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-policy-readback-'))
  process.env.PS_POLICY_STORAGE_ROOT = storageRoot
  try {
    compile()
    const { getDefaultPolicy } = require(compiledModule('main/modules/mock_data.ts'))
    const { applyPolicyToKernel } = require(compiledModule('main/modules/policy_store.ts'))
    const edrIds = [
      'EDR-MEM-001', 'EDR-CRED-001', 'EDR-CRED-002', 'EDR-PERSIST-001',
      'EDR-PERSIST-002', 'EDR-PERSIST-003', 'EDR-DEF-001', 'EDR-DRV-001',
      'EDR-RANSOM-002',
    ]
    const edrPolicy = { rules: edrIds.map((id) => ({ id, enabled: true, mode: 'audit', exceptions: [] })) }
    let applied
    const addon = { dlp: { policy_manager: {
      setPolicy: (value) => { applied = structuredClone(value); return true },
      getPolicy: () => ({
        ...structuredClone(applied),
        edrRuleActions: Object.fromEntries(Object.entries(applied.edrRuleActions)
          .map(([key, value]) => [key, value === 'audit' ? 'log' : value])),
      }),
    } } }

    const result = applyPolicyToKernel(addon, getDefaultPolicy(), edrPolicy)
    assert.equal(result.success, true, 'native log readback must be equivalent to the requested audit action')

    addon.dlp.policy_manager.getPolicy = () => ({
      ...structuredClone(applied),
      fileFilterEnabled: true,
    })
    const dlpMismatch = applyPolicyToKernel(addon, getDefaultPolicy(), edrPolicy)
    assert.equal(dlpMismatch.success, false, 'EDR startup must reject a driver that keeps DLP enabled')
    assert.match(dlpMismatch.error, /fileFilterEnabled/, 'DLP disable mismatch does not identify the field')

    const disabledEdrPolicy = { rules: edrIds.map((id) => ({ id, enabled: false, mode: 'disabled', exceptions: [] })) }
    addon.dlp.policy_manager.getPolicy = () => ({
      ...structuredClone(applied),
      edrRuleActions: Object.fromEntries(Object.keys(applied.edrRuleActions).map((key) => [key, 'allow'])),
    })
    assert.equal(applyPolicyToKernel(addon, getDefaultPolicy(), disabledEdrPolicy).success, true,
      'native allow readback must be equivalent to the requested none action')

    addon.dlp.policy_manager.getPolicy = () => ({
      ...structuredClone(applied),
      edrRuleActions: { ...structuredClone(applied.edrRuleActions), memoryInjection: 'block' },
    })
    const mismatch = applyPolicyToKernel(addon, getDefaultPolicy(), edrPolicy)
    assert.equal(mismatch.success, false, 'a real EDR action mismatch must remain fail-closed')
    assert.match(mismatch.error, /memoryInjection/, 'EDR action mismatch does not identify the differing action set')

    const broker = readFileSync(join(electronRoot, 'main', 'modules', 'system_broker.ts'), 'utf8')
    const runtimeInitialization = broker.slice(
      broker.indexOf('async function initializeBrokerRuntime'),
      broker.indexOf('function scheduleBrokerRuntimeInitialization'),
    )
    assert(runtimeInitialization.indexOf('initializeManagedStorage(') < runtimeInitialization.indexOf('startEdrRuntime('),
      'managed storage ACLs must be initialized before the EDR runtime starts writing')
    assert(runtimeInitialization.indexOf('await loadAndRestore(true,') < runtimeInitialization.indexOf('startEdrRuntime('),
      'core driver protection must be restored before optional EDR runtime initialization')
    const storage = broker.slice(broker.indexOf('function initializeManagedStorage'), broker.indexOf('function brokerQuarantineRoot'))
    assert(storage.indexOf("'/grant:r'") < storage.indexOf('probeManagedStorage(eventsRoot)'),
      'managed storage must be hardened before its write probe runs')
    assert(storage.indexOf('probeManagedStorage(eventsRoot)') < storage.indexOf("'/reset'"),
      'managed storage ACL reset must be a recovery path, not a normal-start operation')
    assert(storage.lastIndexOf('probeManagedStorage(eventsRoot)') > storage.indexOf("'/reset'"),
      'managed storage must be re-probed after ACL recovery')
    assert(storage.includes("[eventsRoot, '/reset'"), 'ACL recovery must be limited to the EDR event directory')
    assert(storage.includes("join(dataRoot, 'edr', 'events-v2')"),
      'active EDR event storage is not isolated from legacy event files with incompatible ACLs')
    assert(!storage.includes("/^events-.*\\.jsonl$/"),
      'managed storage startup still requires append access to every legacy event segment')
    assert(runtimeInitialization.includes('startEdrRuntime(edrStorageRoot, eventStorageRoot)'),
      'EDR runtime does not use the versioned event directory validated during startup')
    for (const stage of ['CREATE', 'WRITE', 'DELETE']) {
      assert(storage.includes(`managedStorageProbeError('${stage}', error)`),
        `managed storage probe does not report its ${stage.toLowerCase()} stage`)
    }
    assert(storage.includes('`MANAGED_STORAGE_PROBE_${stage}_FAILED:'),
      'managed storage probe errors do not include a stable diagnostic stage')
    assert(storage.includes('(error as NodeJS.ErrnoException).code = cause?.code'),
      'managed storage probe drops EPERM/EACCES before ACL recovery can inspect it')
    assert(!storage.includes("[dataRoot, '/reset'"), 'ACL recovery must not reset the complete product data tree')
    assert(storage.includes("['EPERM', 'EACCES']"), 'ACL reset must only run for an access-denied write probe')
    process.stdout.write('EDR kernel policy readback tests passed.\n')
  } finally {
    delete process.env.PS_POLICY_STORAGE_ROOT
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
