const { strict: assert } = require('assert')
const { rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-p0-persistence-rules-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_rule_catalog.ts', 'edr_rule_health.ts', 'edr_command_line.ts',
  'edr_registry_normalizer.ts', 'edr_rules/process_rules.ts', 'edr_rules/credential_rules.ts',
  'edr_rules/persistence_rules.ts', 'edr_engine.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function main() {
  try {
    rmSync(outputRoot, { recursive: true, force: true })
    const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
      '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
    { cwd: electronRoot, encoding: 'utf8' })
    if (result.status !== 0) throw new Error(`persistence rule compilation failed:\n${result.stdout}${result.stderr}`)
    const { EdrEngine, createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))
    const engine = new EdrEngine({ policy: createDefaultEdrPolicy() })
    engine.observeProcessStart({ pid: 10, parentPid: 4, createTimeMs: 100,
      imagePath: 'C:\\Users\\Alice\\Downloads\\setup.exe', processName: 'setup.exe', available: true }, 100)
    engine.enrichProcess('10:100', { signatureTrusted: false, userSid: 'S-1-5-21-1-1001' })

    const registry = (timestampMs, path, valueName, details = {}, action = 'blocked') => engine.ingest({
      schemaVersion: 1, type: 'registry_change', processKey: '10:100', pid: 10, timestampMs,
      target: path, action, details: { registryValueName: valueName, ...details },
    })
    let findings = registry(1_000, 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BadDrv', 'ImagePath', {
      serviceSnapshot: { imagePath: 'C:\\Users\\Alice\\Downloads\\bad.sys', type: 1, start: 1, account: 'LocalSystem' },
      payloadIdentity: { signatureTrusted: false, sha256: 'a'.repeat(64), catalogTrusted: false },
    })
    assert(findings.some((item) => item.ruleId === 'EDR-PERSIST-001' && item.mode === 'block'),
      'untrusted boot driver service was not blocked')

    findings = registry(32_000, 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe', 'Debugger', {
      registryData: 'C:\\Users\\Alice\\AppData\\Local\\Temp\\debugger.exe',
      payloadIdentity: { signatureTrusted: false, sha256: 'b'.repeat(64) },
    })
    assert(findings.some((item) => item.ruleId === 'EDR-PERSIST-002'), 'IFEO debugger persistence was not detected')

    findings = registry(63_000, 'HKU\\S-1-5-21-1-1001_Classes\\CLSID\\{A}\\InprocServer32', '', {
      registryData: 'C:\\Users\\Alice\\AppData\\Local\\evil.dll',
      payloadIdentity: { signatureTrusted: false, sha256: 'c'.repeat(64) },
    })
    assert(findings.some((item) => item.ruleId === 'EDR-PERSIST-003'), 'per-user COM hijack was not detected')

    findings = registry(94_000, 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\PersonalSafer', 'Start', {}, 'blocked')
    assert(findings.some((item) => item.ruleId === 'EDR-DEF-001' && item.mode === 'block'),
      'product service tampering was not represented as a kernel block')

    findings = engine.ingest({ schemaVersion: 1, type: 'image_load', processKey: '10:100', pid: 10,
      timestampMs: 125_000, path: '\\SystemRoot\\System32\\drivers\\vuln.sys', action: 'blocked', details: {
        systemModeImage: true, signatureLevel: 0, signatureType: 0,
        imageIdentity: { signatureTrusted: false, catalogTrusted: false, sha256: 'd'.repeat(64) },
      } })
    assert(findings.some((item) => item.ruleId === 'EDR-DRV-001' && item.mode === 'block'),
      'unsigned kernel image was not detected')

    findings = registry(156_000, 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\GoodSvc', 'ImagePath', {
      serviceSnapshot: { imagePath: 'C:\\Program Files\\Vendor\\svc.exe', type: 16, start: 2, account: 'NT SERVICE\\GoodSvc' },
      payloadIdentity: { signatureTrusted: true, publisher: 'Trusted Vendor', sha256: 'e'.repeat(64), catalogTrusted: true },
      installerTransaction: { policyGeneration: 1, expiresAtMs: 160_000,
        targetCanonicalKey: 'hklm\\system\\currentcontrolset\\services\\goodsvc', payloadSha256: 'e'.repeat(64),
        signatureVerified: true },
    }, 'allowed')
    assert(!findings.some((item) => item.ruleId === 'EDR-PERSIST-001'), 'bound signed installer transaction was ignored')

    findings = registry(187_000, 'HKLM\\Software\\Vendor\\RunHistory', 'x', {
      registryData: 'C:\\Users\\Alice\\x.exe', payloadIdentity: { signatureTrusted: false },
    }, 'allowed')
    assert(!findings.some((item) => item.ruleId.startsWith('EDR-PERSIST-')), 'non-persistence key produced a finding')

    const transactionEngine = new EdrEngine({ policy: createDefaultEdrPolicy() })
    transactionEngine.observeProcessStart({ pid: 11, parentPid: 4, createTimeMs: 101,
      imagePath: 'C:\\Users\\Alice\\Downloads\\setup.exe', processName: 'setup.exe', available: true }, 101)
    transactionEngine.enrichProcess('11:101', { signatureTrusted: false, userSid: 'S-1-5-21-1-1001' })
    const transactionWrite = (timestampMs, valueName, details) => transactionEngine.ingest({
      schemaVersion: 1, type: 'registry_change', processKey: '11:101', pid: 11, timestampMs,
      target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\SplitDrv', action: 'blocked',
      details: { registryValueName: valueName, ...details },
    })
    transactionWrite(220_000, 'ImagePath', {
      registryData: 'C:\\Users\\Alice\\Downloads\\split.sys',
      payloadIdentity: { signatureTrusted: false, catalogTrusted: false, sha256: 'f'.repeat(64) },
    })
    transactionWrite(251_000, 'ObjectName', { registryData: 'LocalSystem' })
    transactionWrite(282_000, 'Start', { registryNumericData: 1 })
    findings = transactionWrite(313_000, 'Type', { registryNumericData: 1 })
    const splitFinding = findings.find((item) => item.ruleId === 'EDR-PERSIST-001')
    assert(splitFinding, 'split service registry transaction was not correlated')
    assert.equal(splitFinding.evidence.payloadPath, 'C:\\Users\\Alice\\Downloads\\split.sys')
    assert.equal(splitFinding.evidence.startType, 1)
    assert.equal(splitFinding.evidence.serviceType, 1)
    assert.equal(splitFinding.evidence.account, 'LocalSystem')
    assert.equal(splitFinding.evidence.payloadSha256, 'f'.repeat(64))
    process.stdout.write('EDR P0 persistence rule tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
