const { strict: assert } = require('assert')
const { existsSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = [
  join(electronRoot, 'main', 'modules', 'edr_types.ts'),
  join(electronRoot, 'main', 'modules', 'edr_engine.ts'),
  join(electronRoot, 'main', 'modules', 'sigma_field_mapping.ts'),
  join(electronRoot, 'main', 'modules', 'sigma_rule_importer.ts'),
]
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compileEngine() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [
    compiler,
    '--target', 'ES2022',
    '--module', 'commonjs',
    '--moduleResolution', 'node',
    '--strict',
    '--skipLibCheck',
    '--rootDir', electronRoot,
    '--outDir', outputRoot,
    ...sources,
  ], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) {
    throw new Error(`EDR test compilation failed:\n${result.stdout}${result.stderr}`)
  }
}

function main() {
  try {
    assert(existsSync(sources[0]), 'edr_types.ts is missing')
    assert(existsSync(sources[1]), 'edr_engine.ts is missing')
    compileEngine()
    const { EdrEngine, createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))
    const { importSigmaRule } = require(compiledModule('main/modules/sigma_rule_importer.ts'))
    const engine = new EdrEngine({ maxProcesses: 3, maxFindings: 20 })

    engine.reconcileProcesses([
      { pid: 99, parentPid: 0, createTimeMs: 0, imagePath: '', processName: 'unknown.exe', available: false },
    ], 50)
    assert.equal(engine.getProcesses().length, 0, 'unknown process creation time produced an unstable key')

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 42, parentPid: 1, createTimeMs: 100, imagePath: 'C:\\a.exe', processName: 'a.exe', available: true },
    ], 100)
    assert.equal(engine.getProcess('42:100').state, 'running')
    assert.equal(engine.getParent('42:100').processKey, '1:1')

    const lineage = new EdrEngine()
    lineage.reconcileProcesses([
      { pid: 10, parentPid: 0, createTimeMs: 500, imagePath: 'C:\\new-parent.exe', processName: 'new-parent.exe', available: true },
      { pid: 11, parentPid: 10, createTimeMs: 400, imagePath: 'C:\\child.exe', processName: 'child.exe', available: true },
    ], 600)
    assert.equal(lineage.getParent('11:400'), undefined, 'PID reuse created a false parent relationship')
    lineage.reconcileProcesses([
      { pid: 11, parentPid: 10, createTimeMs: 400, imagePath: 'C:\\child.exe', processName: 'child.exe', available: true },
    ], 700)
    assert.equal(lineage.getParent('11:400'), undefined, 'invalid parent relationship reappeared after parent exit')
    const preserved = new EdrEngine()
    preserved.observeProcessStart({ pid: 20, parentPid: 0, createTimeMs: 100, imagePath: 'C:\\parent.exe', processName: 'parent.exe', available: true }, 100)
    preserved.observeProcessStart({ pid: 21, parentPid: 20, createTimeMs: 200, imagePath: 'C:\\child.exe', processName: 'child.exe', available: true }, 200)
    preserved.reconcileProcesses([
      { pid: 21, parentPid: 20, createTimeMs: 200, imagePath: 'C:\\child.exe', processName: 'child.exe', available: true },
    ], 400)
    assert.equal(preserved.getParent('21:200').processKey, '20:100', 'verified parent lineage was discarded after parent exit')
    preserved.reconcileProcesses([
      { pid: 22, parentPid: 0, createTimeMs: 300, imagePath: 'C:\\reused-parent.exe', processName: 'reused-parent.exe', available: true },
      { pid: 21, parentPid: 22, createTimeMs: 200, imagePath: 'C:\\child.exe', processName: 'child.exe', available: true },
    ], 500)
    assert.equal(preserved.getProcess('21:200').parentProcessKey, '20:100', 'polling rewrote an immutable kernel-confirmed parent chain')

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 42, parentPid: 1, createTimeMs: 200, imagePath: 'C:\\b.exe', processName: 'b.exe', available: true },
    ], 200)
    assert.equal(engine.getProcess('42:100').state, 'exited')
    assert.equal(engine.getProcess('42:200').state, 'running')
    assert.equal(engine.resolveProcessKey({ schemaVersion: 1, type: 'file_read', timestampMs: 150, pid: 42 }), '42:100', 'delayed event attached to reused PID')

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 43, parentPid: 1, createTimeMs: 300, imagePath: 'C:\\c.exe', processName: 'c.exe', available: true },
      { pid: 44, parentPid: 1, createTimeMs: 400, imagePath: 'C:\\d.exe', processName: 'd.exe', available: true },
    ], 400)
    assert(engine.getProcesses().length <= 3, 'process graph exceeded configured bound')
    assert(engine.getStatus().capabilities.some((item) => item.id === 'process_snapshot'))

    const policy = createDefaultEdrPolicy()
    policy.ransomwareDistinctFileThreshold = 3
    policy.ransomwareWindowMs = 10_000
    policy.incidentCooldownMs = 30_000
    const rules = new EdrEngine({ maxProcesses: 50, maxFindings: 50, policy })
    rules.reconcileProcesses([
      { pid: 500, parentPid: 1, createTimeMs: 5000, imagePath: 'C:\\Program Files\\Microsoft Office\\WINWORD.EXE', processName: 'WINWORD.EXE', available: true },
      { pid: 501, parentPid: 500, createTimeMs: 5010, imagePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', processName: 'powershell.exe', available: true },
      { pid: 600, parentPid: 1, createTimeMs: 6000, imagePath: 'C:\\Users\\Alice\\AppData\\Local\\Temp\\drop.exe', processName: 'drop.exe', available: true },
    ], 6_000)
    rules.enrichProcess('600:6000', { signatureTrusted: false, publisher: '', sha256: 'f'.repeat(64) })

    let findings = rules.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 6_001, processKey: '600:6000', pid: 600, processName: 'drop.exe' })
    assert(findings.some((item) => item.ruleId === 'EDR-PROC-001'), 'user-writable execution was not detected')
    findings = rules.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 6_002, processKey: '501:5010', pid: 501, processName: 'powershell.exe' })
    assert(findings.some((item) => item.ruleId === 'EDR-PROC-002'), 'Office LOLBin child was not detected')

    findings = rules.ingest({
      schemaVersion: 1,
      type: 'registry_change',
      timestampMs: 6_100,
      processKey: '600:6000',
      pid: 600,
      processName: 'drop.exe',
      target: 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\PersonalSafer',
      action: 'blocked',
    })
    assert(findings.some((item) => item.ruleId === 'EDR-DEF-001' && item.mode === 'block' && item.evidence.operationBlocked === true), 'self-protection result was not represented honestly')

    for (let i = 0; i < 3; i++) {
      findings = rules.ingest({
        schemaVersion: 1,
        type: i === 2 ? 'file_delete' : 'file_write',
        timestampMs: 7_000 + i,
        processKey: '600:6000',
        pid: 600,
        processName: 'drop.exe',
        path: `C:\\Users\\Alice\\Documents\\folder${i}\\file${i}.locked`,
        details: {
          originalPath: `C:\\Users\\Alice\\Documents\\folder${i}\\file${i}.docx`,
          extensionChanged: true,
          contentReplaced: true,
        },
      })
    }
    assert(findings.some((item) => item.ruleId === 'EDR-RANSOM-001'), 'ransomware file burst was not detected')

    rules.ingest({
      schemaVersion: 1,
      type: 'content_scan',
      timestampMs: 8_000,
      processKey: '600:6000',
      pid: 600,
      processName: 'drop.exe',
      path: 'C:\\Users\\Alice\\Documents\\secret.docx',
      action: 'blocked',
      direction: 'outbound',
      details: { classification: 'Restricted' },
    })
    rules.ingest({ schemaVersion: 1, type: 'file_read', timestampMs: 8_020, processKey: '600:6000', pid: 600,
      path: 'C:\\Users\\Alice\\Documents\\secret.docx', details: { classification: 'Restricted' } })
    rules.ingest({ schemaVersion: 1, type: 'file_read', timestampMs: 8_030, processKey: '600:6000', pid: 600,
      path: 'C:\\Users\\Alice\\Documents\\finance.xlsx', details: { matches: ['secret'] } })
    rules.ingest({ schemaVersion: 1, type: 'file_write', timestampMs: 8_040, processKey: '600:6000', pid: 600,
      path: 'C:\\Users\\Alice\\AppData\\Local\\Temp\\bundle.zip' })
    findings = rules.ingest({
      schemaVersion: 1,
      type: 'network_connect',
      timestampMs: 8_100,
      processKey: '600:6000',
      pid: 600,
      processName: 'drop.exe',
      target: '203.0.113.9:443',
    })
    assert(findings.some((item) => item.ruleId === 'EDR-EXFIL-001'), 'sensitive-file network sequence was not detected')

    findings = rules.ingest({ schemaVersion: 1, type: 'network_connect', timestampMs: 8_150, processKey: '600:6000', pid: 600, target: '127.0.0.1:443' })
    assert(!findings.some((item) => item.ruleId === 'EDR-EXFIL-001' || item.ruleId === 'EDR-C2-001'), 'loopback traffic was classified as external')
    findings = rules.ingest({ schemaVersion: 1, type: 'network_connect', timestampMs: 8_160, processKey: '600:6000', pid: 600, target: 'files.corp.example.com:443', details: { remoteAddress: '10.20.30.40' } })
    assert(!findings.some((item) => item.ruleId === 'EDR-EXFIL-001' || item.ruleId === 'EDR-C2-001'), 'private remote IP behind an SNI name was classified as external')

    const treeBoundary = new EdrEngine({ policy })
    treeBoundary.reconcileProcesses([
      { pid: 100, parentPid: 1, createTimeMs: 100, imagePath: 'C:\\Windows\\explorer.exe', processName: 'explorer.exe', available: true },
      { pid: 101, parentPid: 100, createTimeMs: 200, imagePath: 'C:\\Tools\\collector.exe', processName: 'collector.exe', available: true },
      { pid: 102, parentPid: 101, createTimeMs: 300, imagePath: 'C:\\Tools\\reader.exe', processName: 'reader.exe', available: true },
      { pid: 103, parentPid: 101, createTimeMs: 400, imagePath: 'C:\\Tools\\archiver.exe', processName: 'archiver.exe', available: true },
      { pid: 104, parentPid: 101, createTimeMs: 500, imagePath: 'C:\\Tools\\sender.exe', processName: 'sender.exe', available: true },
      { pid: 105, parentPid: 100, createTimeMs: 600, imagePath: 'C:\\Program Files\\Browser\\browser.exe', processName: 'browser.exe', available: true },
    ], 1_000)
    treeBoundary.ingest({ schemaVersion: 1, type: 'file_read', timestampMs: 2_000, processKey: '102:300', pid: 102,
      path: 'C:\\Data\\one.docx', details: { classification: 'Restricted' } })
    treeBoundary.ingest({ schemaVersion: 1, type: 'file_read', timestampMs: 2_100, processKey: '102:300', pid: 102,
      path: 'C:\\Data\\two.xlsx', details: { matches: ['secret'] } })
    treeBoundary.ingest({ schemaVersion: 1, type: 'file_write', timestampMs: 2_200, processKey: '103:400', pid: 103,
      path: 'C:\\Temp\\bundle.zip' })
    findings = treeBoundary.ingest({ schemaVersion: 1, type: 'network_connect', timestampMs: 2_300,
      processKey: '105:600', pid: 105, target: '203.0.113.50:443' })
    assert(!findings.some((item) => item.ruleId === 'EDR-EXFIL-001'),
      'unrelated applications under explorer shared actor-tree sequence state')
    findings = treeBoundary.ingest({ schemaVersion: 1, type: 'network_connect', timestampMs: 2_400,
      processKey: '104:500', pid: 104, target: '203.0.113.51:443' })
    assert(findings.some((item) => item.ruleId === 'EDR-EXFIL-001'),
      'bounded descendants of one initiating process did not share actor-tree sequence state')

    const inbound = new EdrEngine({ policy })
    inbound.reconcileProcesses([{ pid: 601, parentPid: 1, createTimeMs: 6010, imagePath: 'C:\\Users\\Alice\\Downloads\\in.exe', processName: 'in.exe', available: true }], 6_010)
    inbound.ingest({ schemaVersion: 1, type: 'content_scan', timestampMs: 8_000, processKey: '601:6010', pid: 601, path: 'C:\\malware.exe', action: 'blocked', direction: 'inbound' })
    findings = inbound.ingest({ schemaVersion: 1, type: 'network_connect', timestampMs: 8_100, processKey: '601:6010', pid: 601, target: '8.8.8.8:443' })
    assert(!findings.some((item) => item.ruleId === 'EDR-EXFIL-001'), 'inbound malware block became exfil evidence')

    const beforeDuplicate = rules.getFindings().filter((item) => item.ruleId === 'EDR-PROC-001').length
    rules.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 8_200, processKey: '600:6000', pid: 600, processName: 'drop.exe' })
    assert.equal(rules.getFindings().filter((item) => item.ruleId === 'EDR-PROC-001').length, beforeDuplicate, 'incident cooldown did not deduplicate findings')

    const exceptedPolicy = createDefaultEdrPolicy()
    exceptedPolicy.rules.find((item) => item.id === 'EDR-PROC-001').exceptions.push({
      id: 'trusted-updater',
      processNames: ['drop.exe'],
      imagePathPrefixes: ['C:\\Users\\Alice\\AppData\\Local\\Temp'],
      publishers: ['Trusted Vendor'],
    })
    const excepted = new EdrEngine({ policy: exceptedPolicy })
    excepted.reconcileProcesses([
      { pid: 700, parentPid: 1, createTimeMs: 7000, imagePath: 'C:\\Users\\Alice\\AppData\\Local\\Temp\\drop.exe', processName: 'drop.exe', available: true },
    ], 7_000)
    excepted.enrichProcess('700:7000', { signatureTrusted: true, publisher: 'Trusted Vendor', sha256: 'a'.repeat(64) })
    findings = excepted.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 7_001, processKey: '700:7000', pid: 700, processName: 'drop.exe' })
    assert(!findings.some((item) => item.ruleId === 'EDR-PROC-001'), 'multi-attribute exception was ignored')

    const unsupportedBlock = createDefaultEdrPolicy()
    unsupportedBlock.rules.find((item) => item.id === 'EDR-PROC-001').mode = 'block'
    assert.throws(() => new EdrEngine({ policy: unsupportedBlock }), /BLOCK_UNSUPPORTED/)
    const supportedDefBlock = createDefaultEdrPolicy()
    supportedDefBlock.rules.find((item) => item.id === 'EDR-DEF-001').mode = 'block'
    const supportedDefEngine = new EdrEngine({ policy: supportedDefBlock })
    assert.equal(supportedDefEngine.getPolicy().rules.find((item) => item.id === 'EDR-DEF-001').blockSupported, true)
    supportedDefEngine.reconcileProcesses([
      { pid: 900, parentPid: 1, createTimeMs: 9000, imagePath: 'C:\\Temp\\attacker.exe', processName: 'attacker.exe', available: true },
    ], 9_000)
    findings = supportedDefEngine.ingest({ schemaVersion: 1, type: 'file_write', timestampMs: 9_001,
      processKey: '900:9000', pid: 900, processName: 'attacker.exe', path: 'C:\\Program Files\\PersonalSafer\\config.json', action: 'allowed' })
    assert(findings.some((item) => item.ruleId === 'EDR-DEF-001' && item.mode === 'block' && item.evidence.operationBlocked === false),
      'signed block policy was downgraded to audit before the broker could coordinate a response')
    const duplicateRule = createDefaultEdrPolicy()
    duplicateRule.rules[1].id = duplicateRule.rules[0].id
    assert.throws(() => new EdrEngine({ policy: duplicateRule }), /INVALID/)

    const sigmaRule = importSigmaRule({
      title: 'Encoded PowerShell', id: '11111111-2222-4333-8444-555555555555', status: 'stable',
      author: 'PersonalSafer Test', license: 'DRL-1.1', level: 'high',
      logsource: { category: 'process_creation', product: 'windows' },
      detection: { selection: { 'Image|endswith': '\\powershell.exe', 'CommandLine|contains': '-enc' }, condition: 'selection' },
    })
    const sigmaEngine = new EdrEngine({ sigmaRules: [sigmaRule] })
    sigmaEngine.reconcileProcesses([{ pid: 910, parentPid: 1, createTimeMs: 9100,
      imagePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', processName: 'powershell.exe', available: true }], 9_100)
    findings = sigmaEngine.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 9_101,
      processKey: '910:9100', pid: 910, processName: 'powershell.exe',
      path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', details: { commandLine: 'powershell.exe -enc AAA' } })
    const sigmaFinding = findings.find((item) => item.ruleId === sigmaRule.id)
    assert(sigmaFinding, 'imported Sigma rule did not evaluate inside the EDR engine')
    assert.equal(sigmaFinding.mode, 'audit')
    assert.equal(sigmaFinding.response, 'alert')
    assert.equal(sigmaFinding.evidence.license, 'DRL-1.1')

    const replacementSigmaRule = importSigmaRule({
      title: 'Suspicious Cmd', id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', status: 'stable',
      author: 'PersonalSafer Test', license: 'DRL-1.1', level: 'medium',
      logsource: { category: 'process_creation', product: 'windows' },
      detection: { selection: { 'Image|endswith': '\\cmd.exe' }, condition: 'selection' },
    })
    sigmaEngine.setSigmaRules([replacementSigmaRule])
    findings = sigmaEngine.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 9_102,
      processKey: '910:9100', pid: 910, processName: 'powershell.exe',
      path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', details: { commandLine: 'powershell.exe -enc BBB' } })
    assert(!findings.some((item) => item.ruleId === sigmaRule.id), 'replaced Sigma rule remained active')
    sigmaEngine.reconcileProcesses([{ pid: 911, parentPid: 1, createTimeMs: 9110,
      imagePath: 'C:\\Windows\\System32\\cmd.exe', processName: 'cmd.exe', available: true }], 9_110)
    findings = sigmaEngine.ingest({ schemaVersion: 1, type: 'process_start', timestampMs: 9_111,
      processKey: '911:9110', pid: 911, processName: 'cmd.exe', path: 'C:\\Windows\\System32\\cmd.exe' })
    assert(findings.some((item) => item.ruleId === replacementSigmaRule.id), 'replacement Sigma rule was not activated')

    process.stdout.write('EDR engine tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
