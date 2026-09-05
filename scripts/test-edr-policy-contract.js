const { strict: assert } = require('assert')
const { mkdtempSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-policy-contract-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_engine.ts', 'edr_store.ts', 'edr_response_store.ts', 'edr_response_coordinator.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR policy contract compilation failed:\n${result.stdout}${result.stderr}`)
}

function clone(value) {
  return JSON.parse(JSON.stringify(value))
}

function legacySix(policy) {
  const ids = new Set(['EDR-PROC-001', 'EDR-PROC-002', 'EDR-DEF-001', 'EDR-RANSOM-001', 'EDR-EXFIL-001'])
  const value = clone(policy)
  value.rulePackVersion = '1.0.0'
  value.rules = value.rules.filter((rule) => ids.has(rule.id))
  const c2 = policy.rules.find((rule) => rule.id === 'EDR-C2-001')
  value.rules.push({ ...clone(c2), id: 'EDR-NET-001', name: 'Untrusted user-writable process opened an external connection' })
  value.responseAuthorizations = value.rules.map((rule) => ({
    ruleId: rule.id, actions: [...rule.authorizedActions], maxProcessTreeTargets: 256, deadlineMs: 30_000,
    requireManagementBypass: rule.authorizedActions.includes('isolate_network'),
  }))
  delete value.ransomwareDistinctDirectoryThreshold
  delete value.scriptChainWindowMs
  delete value.archiveExfilWindowMs
  delete value.lateralMovementWindowMs
  delete value.c2ObservationWindowMs
  return value
}

async function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-policy-'))
  try {
    compile()
    const { EdrEngine, createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))
    const { EdrResponseStore } = require(compiledModule('main/modules/edr_response_store.ts'))
    const { EdrResponseCoordinator } = require(compiledModule('main/modules/edr_response_coordinator.ts'))
    const { EdrStore } = require(compiledModule('main/modules/edr_store.ts'))

    const policy = createDefaultEdrPolicy()
    assert.match(policy.rulePackVersion, /^\d+\.\d+\.\d+$/)
    assert(Number.isFinite(policy.issuedAtMs) && policy.issuedAtMs > 0)
    assert(Number.isFinite(policy.expiresAtMs) && policy.expiresAtMs > policy.issuedAtMs)
    assert(Array.isArray(policy.managementEndpoints))
    assert(Array.isArray(policy.vulnerableDriverSha256))
    assert(Array.isArray(policy.responseAuthorizations) && policy.responseAuthorizations.length > 0)
    assert(policy.rules.every((rule) => Number.isInteger(rule.version) && rule.version > 0))
    assert(policy.rules.every((rule) => Array.isArray(rule.requiredCapabilities)))
    assert(policy.rules.every((rule) => Array.isArray(rule.authorizedActions)))
    assert.equal(policy.rules.find((rule) => rule.id === 'EDR-RANSOM-001').blockSupported, true,
      'RANSOM-001 cannot be promoted to signed block mode after compatibility validation')
    const policyStoreSource = require('fs').readFileSync(join(electronRoot, 'main', 'modules', 'policy_store.ts'), 'utf8')
    assert(policyStoreSource.includes("recoveryInhibition: edrAction('EDR-RANSOM-002')"),
      'signed policy does not map recovery inhibition to the kernel')

    const oneAttributeException = clone(policy)
    oneAttributeException.rules[0].exceptions.push({ id: 'unsafe-name-only', processNames: ['trusted.exe'] })
    assert.throws(() => new EdrEngine({ policy: oneAttributeException }), /EDR_POLICY_EXCEPTION_TOO_BROAD/)

    const badEndpoint = clone(policy)
    badEndpoint.managementEndpoints.push({
      id: 'management-test', purpose: 'management', family: 'ipv4', address: '203.0.113.10',
      prefixLength: 32, protocol: 'tcp', port: 443, expiresAtMs: policy.expiresAtMs,
    })
    badEndpoint.managementEndpoints[0].address = 'policy.example.com'
    assert.throws(() => new EdrEngine({ policy: badEndpoint }), /EDR_POLICY_MANAGEMENT_ENDPOINT_INVALID/)

    const expired = clone(policy)
    expired.expiresAtMs = expired.issuedAtMs
    assert.throws(() => new EdrEngine({ policy: expired }), /EDR_POLICY_VALIDITY_INVALID/)
    const expiredPast = clone(policy)
    expiredPast.issuedAtMs = Date.now() - 10_000
    expiredPast.expiresAtMs = Date.now() - 1
    assert.throws(() => new EdrEngine({ policy: expiredPast }), /EDR_POLICY_EXPIRED/)

    const duplicateAuthorization = clone(policy)
    duplicateAuthorization.responseAuthorizations.push(clone(duplicateAuthorization.responseAuthorizations[0]))
    assert.throws(() => new EdrEngine({ policy: duplicateAuthorization }), /EDR_POLICY_RESPONSE_AUTHORIZATION_INVALID/)

    const removedCapability = clone(policy)
    removedCapability.rules.find((rule) => rule.id === 'EDR-CRED-001').requiredCapabilities = []
    assert.throws(() => new EdrEngine({ policy: removedCapability }), /EDR_POLICY_RULE_INVARIANT_INVALID/)
    const unauthorizedRuleAction = clone(policy)
    unauthorizedRuleAction.rules.find((rule) => rule.id === 'EDR-DEF-001').authorizedActions = ['terminate_process_tree']
    assert.throws(() => new EdrEngine({ policy: unauthorizedRuleAction }), /EDR_POLICY_RULE_INVARIANT_INVALID/)
    const invalidDriverInventory = clone(policy)
    invalidDriverInventory.vulnerableDriverSha256 = ['not-a-sha256']
    assert.throws(() => new EdrEngine({ policy: invalidDriverInventory }), /EDR_POLICY_DRIVER_INVENTORY_INVALID/)

    const legacyRoot = join(storageRoot, 'legacy')
    const legacyPolicy = legacySix(policy)
    delete legacyPolicy.rulePackVersion
    delete legacyPolicy.issuedAtMs
    delete legacyPolicy.expiresAtMs
    delete legacyPolicy.managementEndpoints
    delete legacyPolicy.responseAuthorizations
    delete legacyPolicy.vulnerableDriverSha256
    for (const rule of legacyPolicy.rules) {
      delete rule.version
      delete rule.requiredCapabilities
      delete rule.failureMode
      delete rule.authorizedActions
    }
    require('fs').mkdirSync(legacyRoot, { recursive: true })
    writeFileSync(join(legacyRoot, 'policy.json'), JSON.stringify(legacyPolicy))
    const legacyStore = new EdrStore(legacyRoot)
    const migrated = legacyStore.loadPolicy()
    assert.equal(migrated.rulePackVersion, '2.0.0')
    assert.equal(migrated.rules.length, 24)
    assert.match(legacyStore.getPolicyLoadWarning(), /Migrated legacy EDR policy/)

    const versionOneRoot = join(storageRoot, 'version-one')
    require('fs').mkdirSync(versionOneRoot, { recursive: true })
    writeFileSync(join(versionOneRoot, 'policy.json'), JSON.stringify(legacySix(policy)))
    const versionOneStore = new EdrStore(versionOneRoot)
    const migratedVersionOne = versionOneStore.loadPolicy()
    assert.equal(migratedVersionOne.rulePackVersion, '2.0.0')
    assert.equal(migratedVersionOne.rules.length, 24)

    const finding = {
      id: 'finding-1', schemaVersion: 1, ruleId: 'EDR-C2-001', ruleName: 'test', severity: 'critical', mode: 'block',
      response: 'isolate_network', timestampMs: 1000, processKey: '42:1000', pid: 42, processName: 'sample.exe',
      target: '203.0.113.8:443', summary: 'test', evidence: {}, policyGeneration: policy.policyGeneration,
    }
    const incident = {
      schemaVersion: 1, id: 'incident-1', severity: 'critical', status: 'open', ruleIds: [finding.ruleId], findingIds: [finding.id],
      processKeys: ['42:1000'], firstSeenMs: 1000, lastSeenMs: 1000, responseIds: [], summary: 'test', evidence: {},
    }
    const request = {
      schemaVersion: 1, responseId: 'response-1', incidentId: incident.id, findingId: finding.id, action: 'isolate_network',
      policyGeneration: policy.policyGeneration, requestedAtMs: 2000, requestedBy: 'rule_engine',
      target: { managementEndpointCount: policy.managementEndpoints.length },
    }
    const unauthorizedPolicy = clone(policy)
    const authorization = unauthorizedPolicy.responseAuthorizations.find((item) => item.ruleId === finding.ruleId)
    authorization.actions = []
    unauthorizedPolicy.rules.find((item) => item.id === finding.ruleId).authorizedActions = []
    let calls = 0
    const coordinator = new EdrResponseCoordinator({
      store: new EdrResponseStore(storageRoot), getPolicy: () => unauthorizedPolicy,
      getIncident: () => incident, getFinding: () => finding,
      getCapabilities: () => [{ id: 'network_isolation', state: 'active' }],
      execute: async () => { calls++; return { isolated: true } }, audit: () => {}, sleep: async () => {},
    })
    const rejected = await coordinator.run(request)
    assert.equal(rejected.errorCode, 'EDR_RESPONSE_ACTION_NOT_AUTHORIZED')
    assert.equal(calls, 0)

    process.stdout.write('EDR policy contract tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1 })
