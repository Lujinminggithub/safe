const { strict: assert } = require('assert')
const { rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-p1-sequence-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_network_profile.ts', 'edr_rules/p1_sequence_rules.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error('P1 sequence compilation failed:\n' + result.stdout + result.stderr)
}

function observation(type, timestampMs, target = '', details = {}, path = '') {
  return { schemaVersion: 1, type, timestampMs, processKey: '50:1000', pid: 50, target, path, details }
}

function main() {
  try {
    compile()
    const { EdrP1SequenceInspector } = require(compiledModule('main/modules/edr_rules/p1_sequence_rules.ts'))
    const node = { pid: 50, parentPid: 1, createTimeMs: 1000, processKey: '50:1000',
      processName: 'payload.exe', imagePath: 'C:\\Users\\Alice\\payload.exe', state: 'running',
      identity: { signatureTrusted: false } }
    const treeContext = { actorTreeKey: '10:500', archiveExfilWindowMs: 10_000,
      lateralMovementWindowMs: 10_000, c2ObservationWindowMs: 120_000 }

    const lateral = new EdrP1SequenceInspector()
    lateral.inspect(observation('process_start', 2_000, '', { commandTokens: ['psexec'] }), node, treeContext)
    assert(lateral.inspect(observation('network_connect', 11_000, '10.0.0.8:445',
      { remoteAddress: '10.0.0.8', remotePort: 445 }), node, treeContext)
      .some((item) => item.ruleId === 'EDR-LATERAL-001'))
    assert.equal(lateral.inspect(observation('network_connect', 12_500, '10.0.0.9:445',
      { remoteAddress: '10.0.0.9', remotePort: 445 }), node, treeContext).length, 0,
    'lateral movement ignored the signed policy window')
    const benignSmb = new EdrP1SequenceInspector()
    assert.equal(benignSmb.inspect(observation('network_connect', 2_500, '10.0.0.8:445',
      { remoteAddress: '10.0.0.8', remotePort: 445 }), node).length, 0, 'single SMB connection fired lateral movement')

    const exfil = new EdrP1SequenceInspector()
    exfil.inspect(observation('content_scan', 3_000, '', { classification: 'Restricted' }, 'C:\\Data\\one.docx'), node)
    exfil.inspect(observation('file_read', 3_100, '', { matches: ['secret'] }, 'C:\\Data\\two.xlsx'), node)
    exfil.inspect(observation('file_write', 3_200, '', {}, 'C:\\Temp\\bundle.zip'), node)
    assert(exfil.inspect(observation('network_connect', 3_500, '203.0.113.9:443',
      { remoteAddress: '203.0.113.9', remotePort: 443 }), node).some((item) => item.ruleId === 'EDR-EXFIL-001'))
    const treeExfil = new EdrP1SequenceInspector()
    treeExfil.inspect(observation('content_scan', 4_000, '', { classification: 'Restricted' }, 'C:\\Data\\one.docx'), node, treeContext)
    treeExfil.inspect({ ...observation('file_read', 4_100, '', { matches: ['secret'] }, 'C:\\Data\\two.xlsx'), processKey: '51:1100' },
      { ...node, pid: 51, processKey: '51:1100' }, treeContext)
    treeExfil.inspect({ ...observation('file_write', 4_200, '', {}, 'C:\\Temp\\bundle.zip'), processKey: '52:1200' },
      { ...node, pid: 52, processKey: '52:1200' }, treeContext)
    assert(treeExfil.inspect({ ...observation('network_connect', 4_500, '203.0.113.9:443',
      { remoteAddress: '203.0.113.9', remotePort: 443 }), processKey: '53:1300' },
      { ...node, pid: 53, processKey: '53:1300' }, treeContext).some((item) => item.ruleId === 'EDR-EXFIL-001'),
    'events from one actor tree were not correlated')
    assert.equal(treeExfil.inspect(observation('network_connect', 4_500, '203.0.113.10:443',
      { remoteAddress: '203.0.113.10', remotePort: 443 }), node, { ...treeContext, actorTreeKey: '99:900' }).length, 0,
    'unrelated actor trees shared sequence state')

    const c2 = new EdrP1SequenceInspector()
    let c2Matches = []
    for (const timestamp of [10_000, 40_000, 70_000, 100_000]) {
      c2Matches = c2.inspect(observation('network_connect', timestamp, '198.51.100.20:443',
        { remoteAddress: '198.51.100.20', remotePort: 443, protocol: 17 }), node)
    }
    assert(c2Matches.some((item) => item.ruleId === 'EDR-C2-001'), 'periodic C2 sequence was missed')
    assert(c2Matches.find((item) => item.ruleId === 'EDR-C2-001').evidence.networkFallback.includes('quic'),
      'QUIC/DoH fallback evidence was not retained')
    const burst = new EdrP1SequenceInspector()
    let burstMatches = []
    for (const timestamp of [10_000, 10_050, 10_100, 10_150]) {
      burstMatches = burst.inspect(observation('network_connect', timestamp, '198.51.100.21:443',
        { remoteAddress: '198.51.100.21', remotePort: 443 }), node)
    }
    assert(!burstMatches.some((item) => item.ruleId === 'EDR-C2-001'), 'short connection burst was called periodic C2')
    const longWindowC2 = new EdrP1SequenceInspector()
    let longMatches = []
    for (const timestamp of [10_000, 1_810_000, 3_610_000, 5_410_000]) {
      longMatches = longWindowC2.inspect(observation('network_connect', timestamp, '198.51.100.22:443',
        { remoteAddress: '198.51.100.22', remotePort: 443 }), node,
      { actorTreeKey: node.processKey, c2ObservationWindowMs: 2 * 60 * 60_000 })
    }
    assert(longMatches.some((item) => item.ruleId === 'EDR-C2-001'), 'C2 policy windows above one hour were truncated')

    const discovery = new EdrP1SequenceInspector()
    for (const [timestamp, family] of [[20_000, 'accounts'], [20_100, 'shares'], [20_200, 'documents']]) {
      discovery.inspect(observation('file_read', timestamp, '', { discoveryFamily: family }, 'C:\\Data\\' + family + '.txt'), node)
    }
    assert(discovery.inspect(observation('network_connect', 20_500, '203.0.113.10:443',
      { remoteAddress: '203.0.113.10', remotePort: 443 }), node).some((item) => item.ruleId === 'EDR-DISCOVERY-001'))
    const commandDiscovery = new EdrP1SequenceInspector()
    commandDiscovery.inspect(observation('process_start', 21_000, '', { commandTokens: ['whoami', 'nltest', 'ipconfig'] }), node)
    assert(commandDiscovery.inspect(observation('network_connect', 21_500, '203.0.113.11:443',
      { remoteAddress: '203.0.113.11', remotePort: 443 }), node).some((item) => item.ruleId === 'EDR-DISCOVERY-001'),
    'host/domain discovery commands were not correlated with follow-on network activity')
    for (const target of ['localhost:443', 'fileserver:443', 'server.corp:443']) {
      const internal = new EdrP1SequenceInspector()
      for (const timestamp of [30_000, 60_000, 90_000, 120_000]) {
        assert(!internal.inspect(observation('network_connect', timestamp, target), node)
          .some((item) => item.ruleId === 'EDR-C2-001'), `internal hostname ${target} was classified as external`)
      }
    }
    process.stdout.write('EDR P1 network sequence rule tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
