const { strict: assert } = require('node:assert')
const { existsSync, readFileSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.community-reputation-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const source = join(electronRoot, 'main', 'modules', 'community_reputation_importer.ts')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, source],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`community reputation compilation failed:\n${result.stdout}${result.stderr}`)
}

function pack() {
  return {
    schemaVersion: 1,
    version: 'urlhaus-threatfox-2026.08.09.1',
    issuedAtMs: 1000,
    expiresAtMs: 10_000,
    indicators: [
      { source: 'urlhaus', type: 'url', value: 'https://Payload.Bad.Example/drop.exe', confidence: 90 },
      { source: 'urlhaus', type: 'domain', value: 'payload.bad.example.', confidence: 90 },
      { source: 'threatfox', type: 'ip_cidr', value: '203.0.113.8/32', confidence: 85 },
      { source: 'threatfox', type: 'ip_cidr', value: '10.0.0.1/32', confidence: 100 },
      { source: 'threatfox', type: 'sha256', value: 'a'.repeat(64), confidence: 95 },
    ],
  }
}

function main() {
  assert(existsSync(source), 'community_reputation_importer.ts is missing')
  compile()
  const { importCommunityReputationPack, overlayCommunityReputation } = require(compiledModule('main/modules/community_reputation_importer.ts'))
  const imported = importCommunityReputationPack(pack(), 5_000)
  assert.equal(imported.active, true)
  assert.deepEqual(imported.blockedDomains, ['payload.bad.example'])
  assert.deepEqual(imported.blockedIpPrefixes, ['203.0.113.8/32'])
  assert.deepEqual(imported.maliciousSha256, ['a'.repeat(64)])

  const policy = overlayCommunityReputation({
    policyGeneration: 7,
    blockedDomains: ['managed.example'],
    webProtection: { enabled: true, blockedDomains: ['managed.example'], blockedIpPrefixes: ['198.51.100.0/24'], reputationVersion: 'managed', reputationExpiresAtMs: 0 },
  }, imported)
  assert.deepEqual(policy.webProtection.blockedDomains, ['managed.example', 'payload.bad.example'])
  assert.deepEqual(policy.webProtection.blockedIpPrefixes, ['198.51.100.0/24', '203.0.113.8/32'])
  assert.equal(policy.policyGeneration, 7)

  const expired = importCommunityReputationPack(pack(), 10_001)
  assert.equal(expired.active, false)
  assert.deepEqual(expired.blockedDomains, [])
  assert.throws(() => importCommunityReputationPack({ ...pack(), unexpected: true }, 5_000), /COMMUNITY_REPUTATION_FIELD_UNKNOWN/)
  const broker = readFileSync(join(electronRoot, 'main', 'modules', 'system_broker.ts'), 'utf8')
  assert(broker.includes('withCommunityReputation('), 'broker does not overlay community reputation before applying policy')
  assert(broker.includes('communityReputationExpiryTimer'), 'broker does not remove expired community reputation')
  process.stdout.write('Community reputation importer tests passed.\n')
}

try { main() } finally { rmSync(outputRoot, { recursive: true, force: true }) }
