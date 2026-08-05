const { strict: assert } = require('assert')
const { existsSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = [
  join(electronRoot, 'main', 'modules', 'edr_types.ts'),
  join(electronRoot, 'main', 'modules', 'edr_engine.ts'),
]

function compileEngine() {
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
  if (result.status !== 0) {
    throw new Error(`EDR test compilation failed:\n${result.stdout}${result.stderr}`)
  }
}

function main() {
  try {
    assert(existsSync(sources[0]), 'edr_types.ts is missing')
    assert(existsSync(sources[1]), 'edr_engine.ts is missing')
    compileEngine()
    const { EdrEngine, createDefaultEdrPolicy } = require(join(outputRoot, 'edr_engine.js'))
    const engine = new EdrEngine({ maxProcesses: 3, maxFindings: 20 })

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 42, parentPid: 1, createTimeMs: 100, imagePath: 'C:\\a.exe', processName: 'a.exe', available: true },
    ], 100)
    assert.equal(engine.getProcess('42:100').state, 'running')
    assert.equal(engine.getParent('42:100').processKey, '1:1')

    engine.reconcileProcesses([
      { pid: 1, parentPid: 0, createTimeMs: 1, imagePath: 'C:\\Windows\\init.exe', processName: 'init.exe', available: true },
      { pid: 42, parentPid: 1, createTimeMs: 200, imagePath: 'C:\\b.exe', processName: 'b.exe', available: true },
    ], 200)
    assert.equal(engine.getProcess('42:100').state, 'exited')
    assert.equal(engine.getProcess('42:200').state, 'running')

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
    })
    assert(findings.some((item) => item.ruleId === 'EDR-DEF-001' && item.mode === 'block'), 'self-protection tamper was not blocked')

    for (let i = 0; i < 3; i++) {
      findings = rules.ingest({
        schemaVersion: 1,
        type: i === 2 ? 'file_delete' : 'file_write',
        timestampMs: 7_000 + i,
        processKey: '600:6000',
        pid: 600,
        processName: 'drop.exe',
        path: `C:\\Users\\Alice\\Documents\\folder${i}\\file${i}.docx`,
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
      details: { classification: 'Restricted' },
    })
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

    process.stdout.write('EDR engine tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
