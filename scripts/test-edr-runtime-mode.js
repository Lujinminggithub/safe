const { strict: assert } = require('assert')
const { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-runtime-mode-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['mock_data.ts', 'policy_matrix.ts', 'runtime.ts', 'policy_store.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR runtime mode compilation failed:\n${result.stdout}${result.stderr}`)
}

function assertDlpDisabled(policy) {
  assert.equal(policy.fileFilterEnabled, false)
  assert.equal(policy.networkFilterEnabled, policy.webProtection.enabled,
    'WFP must remain active only for web protection')
  assert.equal(policy.auditEnabled, false)
  assert.deepEqual(policy.unifiedRules, [])
  assert(Object.values(policy.endpointControls).every((control) => control.enabled === false))
  assert.equal(policy.applicationControl.enabled, false)
  assert.equal(policy.applicationControl.imNetworkFallbackBlock, false)
  assert.equal(policy.applicationControl.cloudNetworkFallbackBlock, false)
  assert(Object.values(policy.fileActions).every((action) => action === 'none'))
  assert(Object.values(policy.networkActions).every((action) => action === 'none'))
  assert.equal(policy.fileContentInspection.enabled, false)
  assert.equal(policy.fileContentInspection.ocr.enabled, false)
  assert.deepEqual(policy.fileContentInspection.keywords, [])
  assert.deepEqual(policy.fileContentInspection.regexPatterns, [])
  assert.deepEqual(policy.webProtection.blockedDomains, [])
  for (const field of [
    'fileExtensions', 'processWhitelist', 'processBlacklist', 'blockedPorts', 'blockedDomains',
    'blockedUrls', 'blockedFtpCommands', 'blockedFtpPaths', 'blockedFtpContentPatterns',
    'blockedHttpHeaders', 'blockedHttpTrailers', 'blockedHttpBodyPatterns', 'blockedJsonKeys',
    'blockedJsonPaths', 'blockedJsonValues',
  ]) assert.deepEqual(policy[field], [], `${field} remains active in EDR mode`)
}

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-runtime-mode-'))
  process.env.PS_POLICY_STORAGE_ROOT = storageRoot
  try {
    compile()
    const { getDefaultPolicy } = require(compiledModule('main/modules/mock_data.ts'))
    const store = require(compiledModule('main/modules/policy_store.ts'))
    const expired = getDefaultPolicy()
    expired.webProtection.blockedDomains = ['expired.example']
    expired.webProtection.blockedIpPrefixes = ['203.0.113.0/24']
    expired.webProtection.reputationExpiresAtMs = Date.now() - 1
    const expiredKernel = store.toKernelPolicy(expired)
    assert.deepEqual(expiredKernel.blockedDomains, [])
    assert.deepEqual(expiredKernel.blockedIpPrefixes, [])
    const legacyPolicy = getDefaultPolicy()
    legacyPolicy.policyGeneration = 27
    legacyPolicy.malwareProtection.engine.providers = ['defender']
    legacyPolicy.endpointControls.clipboard.enabled = true
    legacyPolicy.endpointControls.screenshot.enabled = true
    legacyPolicy.endpointControls.screenshot.block = true
    legacyPolicy.fileContentInspection.keywords = ['机密']
    legacyPolicy.blockedDomains = ['baidu.com']
    mkdirSync(storageRoot, { recursive: true })
    writeFileSync(join(storageRoot, 'policy.json'), JSON.stringify({ version: 1, policy: legacyPolicy }))

    const initialized = store.initializePolicyStore()
    assert.equal(initialized.policyGeneration, 27)
    assert.deepEqual(initialized.malwareProtection.engine.providers, ['clamav', 'yara_x'],
      'version 1 policy did not migrate from the legacy Defender provider selection')
    assertDlpDisabled(initialized)
    const migratedDocument = JSON.parse(readFileSync(join(storageRoot, 'policy.json'), 'utf8'))
    assert.equal(migratedDocument.version, 2, 'migrated policy was not marked with the current storage version')
    assertDlpDisabled(migratedDocument.policy)

    const update = getDefaultPolicy()
    update.policyGeneration = 28
    update.endpointControls.clipboard.enabled = true
    update.endpointControls.screenshot.enabled = true
    update.fileContentInspection.keywords = ['机密']
    update.blockedDomains = ['example.com']
    assertDlpDisabled(store.persistPolicyFromSource(update).policy)
    assertDlpDisabled(store.preparePolicyUpdate(update))
    process.stdout.write('EDR runtime mode contract passed.\n')
  } finally {
    delete process.env.PS_POLICY_STORAGE_ROOT
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
