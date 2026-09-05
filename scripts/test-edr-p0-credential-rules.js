const { strict: assert } = require('assert')
const { readFileSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-p0-credential-rules-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_rule_catalog.ts', 'edr_rule_health.ts', 'edr_command_line.ts',
  'edr_rules/process_rules.ts', 'edr_rules/credential_rules.ts', 'edr_engine.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR credential rule compilation failed:\n${result.stdout}${result.stderr}`)
}

function observe(engine, details, action = 'observed', timestampMs = 300) {
  return engine.ingest({ schemaVersion: 1, type: 'handle_access', processKey: '10:100', pid: 10,
    processName: 'attack.exe', timestampMs, target: 'lsass.exe', action, details })
}

function main() {
  try {
    compile()
    const rules = require(compiledModule('main/modules/edr_rules/credential_rules.ts'))
    const { EdrEngine, createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))

    assert(rules.isProcessInjectionAccess(0x0028), 'VM_OPERATION + VM_WRITE was not classified as injection access')
    assert(rules.isProcessInjectionAccess(0x0002), 'CREATE_THREAD was not classified as injection access')
    assert(!rules.isProcessInjectionAccess(0x1000), 'query-only access was classified as injection')
    assert(rules.isCredentialProcessAccess(0x0010), 'VM_READ was not classified as credential access')
    assert(rules.isCredentialThreadAccess(0x0010), 'THREAD_SET_CONTEXT was not classified as credential access')
    assert(rules.classifyCredentialStoreTarget('\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SAM').credentialStore)
    assert(rules.classifyCredentialStoreTarget('\\Device\\HarddiskVolumeShadowCopy2\\Windows\\NTDS\\ntds.dit').shadowCopy)
    assert(!rules.classifyCredentialStoreTarget('C:\\Users\\Alice\\Documents\\sam-notes.txt').credentialStore)

    const engine = new EdrEngine({ policy: createDefaultEdrPolicy() })
    engine.observeProcessStart({ pid: 10, parentPid: 1, createTimeMs: 100,
      imagePath: 'C:\\Users\\Alice\\Downloads\\attack.exe', processName: 'attack.exe', available: true }, 100)
    engine.enrichProcess('10:100', { signatureTrusted: false, publisher: '', userSid: 'S-1-5-21-1-1001' })
    engine.observeProcessStart({ pid: 20, parentPid: 4, createTimeMs: 200,
      imagePath: 'C:\\Windows\\System32\\lsass.exe', processName: 'lsass.exe', available: true }, 200)

    let findings = observe(engine, { targetProcessKey: '20:200', targetProcessName: 'lsass.exe',
      targetFlags: 1, objectType: 1, requestedAccess: 0x0038, grantedAccess: 0x0038, removedAccess: 0 })
    assert(findings.some((item) => item.ruleId === 'EDR-MEM-001'), 'cross-process injection rights were not detected')
    assert(findings.some((item) => item.ruleId === 'EDR-CRED-001' && item.mode === 'block' && item.evidence.operationBlocked === false),
      'signed block intent was lost when the kernel reported an allowed credential operation')

    findings = observe(engine, { targetProcessKey: '20:200', targetProcessName: 'lsass.exe',
      targetFlags: 1, objectType: 1, requestedAccess: 0x0010, grantedAccess: 0, removedAccess: 0x0010 }, 'blocked', 31_000)
    assert(findings.some((item) => item.ruleId === 'EDR-CRED-001' && item.mode === 'block'),
      'kernel-stripped credential access was not represented as a block')
    findings = observe(engine, { targetProcessKey: '20:200', targetProcessName: 'lsass.exe',
      targetFlags: 1, objectType: 2, requestedAccess: 0x0010, grantedAccess: 0, removedAccess: 0x0010 }, 'blocked', 61_000)
    assert(findings.some((item) => item.ruleId === 'EDR-CRED-001' && item.mode === 'block'),
      'kernel-stripped credential thread access was not represented as a block')

    findings = engine.ingest({ schemaVersion: 1, type: 'file_read', processKey: '10:100', pid: 10,
      timestampMs: 92_000, path: '\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SECURITY',
      action: 'blocked', details: { desiredAccess: 1 } })
    assert(findings.some((item) => item.ruleId === 'EDR-CRED-002' && item.mode === 'block'),
      'blocked credential hive read was not detected')

    const exceptedPolicy = createDefaultEdrPolicy()
    exceptedPolicy.rules.find((item) => item.id === 'EDR-CRED-001').exceptions = [{
      id: 'trusted-security-service',
      publishers: ['Trusted Security Vendor'],
      imagePathPrefixes: ['C:\\Program Files\\Trusted Security'],
      userSids: ['S-1-5-80-1234'],
      expiresAtMs: exceptedPolicy.expiresAtMs,
    }]
    const excepted = new EdrEngine({ policy: exceptedPolicy })
    excepted.observeProcessStart({ pid: 40, parentPid: 4, createTimeMs: 100,
      imagePath: 'C:\\Program Files\\Trusted Security\\agent.exe', processName: 'agent.exe', available: true }, 100)
    excepted.enrichProcess('40:100', { signatureTrusted: true, publisher: 'Trusted Security Vendor', userSid: 'S-1-5-80-1234' })
    findings = excepted.ingest({ schemaVersion: 1, type: 'handle_access', processKey: '40:100', pid: 40,
      timestampMs: 300, target: 'lsass.exe', action: 'observed', details: {
        targetFlags: 1, objectType: 1, requestedAccess: 0x10, grantedAccess: 0x10, removedAccess: 0,
      } })
    assert(!findings.some((item) => item.ruleId === 'EDR-CRED-001'), 'three-attribute trusted service exception was ignored')
    excepted.enrichProcess('40:100', { userSid: 'S-1-5-21-1-1001' })
    findings = excepted.ingest({ schemaVersion: 1, type: 'handle_access', processKey: '40:100', pid: 40,
      timestampMs: 31_000, target: 'lsass.exe', action: 'observed', details: {
        targetFlags: 1, objectType: 1, requestedAccess: 0x10, grantedAccess: 0x10, removedAccess: 0,
      } })
    assert(findings.some((item) => item.ruleId === 'EDR-CRED-001'), 'wrong service SID bypassed a three-attribute exception')

    engine.observeProcessStart({ pid: 50, parentPid: 4, createTimeMs: 94_000,
      imagePath: 'C:\\Program Files\\Backup Vendor\\backup.exe', processName: 'backup.exe', available: true }, 94_000)
    engine.enrichProcess('50:94000', { signatureTrusted: true, publisher: 'Trusted Security Vendor', userSid: 'S-1-5-80-999' })
    findings = engine.ingest({ schemaVersion: 1, type: 'file_read', processKey: '50:94000', pid: 50,
      timestampMs: 95_000, path: '\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SAM', action: 'allowed',
      details: { backupTransaction: true, backupWindowExpiresAtMs: 96_000,
        backupDestination: 'C:\\ProgramData\\Backup Vendor\\staging', securityProductSigner: true } })
    assert(!findings.some((item) => item.ruleId === 'EDR-CRED-002'), 'fully bound backup transaction was not excepted')

    findings = engine.ingest({ schemaVersion: 1, type: 'file_read', processKey: '10:100', pid: 10,
      timestampMs: 123_000, path: 'C:\\Users\\Alice\\Documents\\sam-notes.txt', action: 'allowed' })
    assert(!findings.some((item) => item.ruleId === 'EDR-CRED-002'), 'ordinary file produced a credential-store finding')

    const protocol = readFileSync(join(root, 'src', 'shared', 'edr_protocol.h'), 'utf8')
    const protect = readFileSync(join(root, 'src', 'kernel', 'core', 'protect.c'), 'utf8')
    const policy = readFileSync(join(root, 'src', 'kernel', 'policy', 'policy_engine.c'), 'utf8')
    const fileFilter = readFileSync(join(root, 'src', 'kernel', 'filter', 'fltmgr.c'), 'utf8')
    const nativePolicy = readFileSync(join(root, 'src', 'native', 'src', 'dlp', 'policy_manager.cpp'), 'utf8')
    const policyStore = readFileSync(join(root, 'src', 'electron', 'main', 'modules', 'policy_store.ts'), 'utf8')
    assert(protocol.includes('PS_EDR_HANDLE_TARGET_CREDENTIAL'), 'handle target classification is absent from the ABI')
    assert(protect.includes('PolicyEngineQueryEdrCredentialProcessAction'), 'Ob callback is not gated by kernel EDR policy')
    assert(protect.includes('CredentialPids'), 'credential target identity is not pinned at trusted process creation')
    assert(!protect.includes('_stricmp(name, "lsass.exe")'), 'credential target still relies on a spoofable basename')
    assert(policy.includes('EdrCredentialProcessAction'), 'credential process mode is not stored in the kernel policy')
    assert(policy.includes('EdrCredentialStoreAction'), 'credential-store mode is not stored in the kernel policy')
    assert(fileFilter.includes('IsCredentialStoreFilePath'), 'MiniFilter has no credential-store guard')
    assert(nativePolicy.includes('edrRuleActions'), 'native policy bridge does not carry EDR actions')
    assert(policyStore.includes('kernel EDR policy readback mismatch'), 'Broker does not fail closed on EDR policy readback mismatch')
    process.stdout.write('EDR P0 credential rule tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
