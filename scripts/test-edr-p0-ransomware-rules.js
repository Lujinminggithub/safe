const { strict: assert } = require('assert')
const { rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-p0-ransomware-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_rule_catalog.ts', 'edr_rule_health.ts', 'edr_command_line.ts',
  'edr_registry_normalizer.ts', 'edr_rate_window.ts', 'edr_rules/process_rules.ts',
  'edr_rules/credential_rules.ts', 'edr_rules/persistence_rules.ts', 'edr_rules/ransomware_rules.ts',
  'edr_engine.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function main() {
  try {
    rmSync(outputRoot, { recursive: true, force: true })
    const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
      '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
    { cwd: electronRoot, encoding: 'utf8' })
    if (result.status !== 0) throw new Error(`ransomware rule compilation failed:\n${result.stdout}${result.stderr}`)
    const { EdrEngine, createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))

    const createEngine = (pid = 40, createTimeMs = 400) => {
      const engine = new EdrEngine({ policy: createDefaultEdrPolicy() })
      engine.observeProcessStart({ pid, parentPid: 4, createTimeMs,
        imagePath: 'C:\\Users\\Alice\\Downloads\\payload.exe', processName: 'payload.exe', available: true }, createTimeMs)
      engine.enrichProcess(`${pid}:${createTimeMs}`, { signatureTrusted: false, userSid: 'S-1-5-21-1-1001' })
      return engine
    }
    const mutate = (engine, index, timestampMs, details = {}) => engine.ingest({
      schemaVersion: 1, type: 'file_rename', processKey: '40:400', pid: 40, timestampMs,
      path: `C:\\Users\\Alice\\Documents\\d${index % 3}\\file${index}.locked`, action: 'observed',
      details: { originalPath: `C:\\Users\\Alice\\Documents\\d${index % 3}\\file${index}.docx`,
        extensionChanged: true, contentReplaced: true, ...details },
    })

    const engine = createEngine()
    let findings = []
    for (let i = 0; i < 19; i++) findings.push(...mutate(engine, i, 1_000 + i * 400))
    assert(!findings.some((item) => item.ruleId === 'EDR-RANSOM-001'), 'burst fired below the file threshold')
    assert.equal(mutate(engine, 18, 8_800).length, 0, 'duplicate path advanced the distinct-file window')
    findings = mutate(engine, 19, 9_000)
    assert(findings.some((item) => item.ruleId === 'EDR-RANSOM-001' && item.mode === 'audit'),
      'threshold boundary with replacement evidence did not trigger')
    const ransom = findings.find((item) => item.ruleId === 'EDR-RANSOM-001')
    assert.equal(ransom.evidence.distinctFiles, 20)
    assert.equal(ransom.evidence.distinctDirectories, 3)
    assert(ransom.evidence.extensionChanges >= 20 && ransom.evidence.replacementEvents >= 20)

    const cleanWriter = createEngine()
    for (let i = 0; i < 25; i++) {
      findings = cleanWriter.ingest({ schemaVersion: 1, type: 'file_write', processKey: '40:400', pid: 40,
        timestampMs: 20_000 + i * 200, path: `C:\\Users\\Alice\\Documents\\d${i % 3}\\normal${i}.docx`,
        details: { contentReplaced: false, extensionChanged: false } })
    }
    assert(!findings.some((item) => item.ruleId === 'EDR-RANSOM-001'), 'ordinary high-volume writes triggered ransomware')

    const expiredWindow = createEngine()
    for (let i = 0; i < 19; i++) mutate(expiredWindow, i, 50_000 + i)
    findings = mutate(expiredWindow, 19, 60_001)
    assert(!findings.some((item) => item.ruleId === 'EDR-RANSOM-001'), 'expired file mutations remained in the rate window')

    const backup = createEngine()
    backup.enrichProcess('40:400', { signatureTrusted: true, publisher: 'Approved Backup Vendor',
      sha256: 'b'.repeat(64), userSid: 'S-1-5-21-1-1001' })
    for (let i = 0; i < 19; i++) mutate(backup, i, 70_000 + i * 100)
    findings = mutate(backup, 19, 72_000, {
      backupTransaction: true, backupWindowExpiresAtMs: 73_000, interactiveConfirmed: true,
      backupPublisher: 'Approved Backup Vendor', backupSha256: 'b'.repeat(64),
      backupDestination: 'D:\\Backups\\Alice', backupDestinationType: 'backup',
      baselineMaxMutations: 100, baselineMaxDirectories: 10,
    })
    assert(!findings.some((item) => item.ruleId === 'EDR-RANSOM-001'), 'bounded signed backup workflow was not exempted')

    const recovery = createEngine(41, 410)
    findings = recovery.ingest({ schemaVersion: 1, type: 'process_start', processKey: '41:410', pid: 41,
      timestampMs: 30_000, action: 'blocked', details: {
        commandLine: 'vssadmin.exe Delete Shadows /All /Quiet', kernelDecision: 'blocked' } })
    assert(findings.some((item) => item.ruleId === 'EDR-RANSOM-002' && item.mode === 'block'),
      'shadow-copy deletion was not detected')
    const benign = createEngine(42, 420)
    findings = benign.ingest({ schemaVersion: 1, type: 'process_start', processKey: '42:420', pid: 42,
      timestampMs: 31_000, action: 'allowed', details: { commandLine: 'vssadmin.exe list shadows' } })
    assert(!findings.some((item) => item.ruleId === 'EDR-RANSOM-002'), 'read-only VSS command was blocked')

    const registry = createEngine(43, 430)
    findings = registry.ingest({ schemaVersion: 1, type: 'registry_change', processKey: '43:430', pid: 43,
      timestampMs: 32_000, target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\VSS', action: 'blocked',
      details: { registryValueName: 'Start', registryNumericData: 4 } })
    assert(findings.some((item) => item.ruleId === 'EDR-RANSOM-002'), 'backup service disable was not detected')

    const approved = createEngine(44, 440)
    approved.enrichProcess('44:440', { signatureTrusted: true, publisher: 'Approved Backup Vendor',
      sha256: 'a'.repeat(64), userSid: 'S-1-5-21-1-1001' })
    findings = approved.ingest({ schemaVersion: 1, type: 'process_start', processKey: '44:440', pid: 44,
      timestampMs: 33_000, action: 'allowed', details: {
        commandLine: 'wbadmin.exe delete catalog -quiet', backupTransaction: true,
        backupWindowExpiresAtMs: 34_000, interactiveConfirmed: true,
        backupPublisher: 'Approved Backup Vendor', backupSha256: 'a'.repeat(64),
      } })
    assert(!findings.some((item) => item.ruleId === 'EDR-RANSOM-002'), 'approved interactive backup workflow was blocked')

    process.stdout.write('EDR P0 ransomware rule tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
