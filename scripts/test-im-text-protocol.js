const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-protocol-'))
try {
  const outfile = join(output, 'protocol.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/im_text_protocol.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  const profile = { schemaVersion: 1, adapterId: 'test-chat', platforms: ['windows', 'linux', 'macos'],
    process: { names: ['chat'], publishers: ['Trusted'], architectures: ['x64', 'arm64'] },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true } }
  assert.deepEqual(api.parseImApplicationProfile(profile), profile)
  for (const invalid of [
    { ...profile, unknown: true },
    { ...profile, platforms: ['android'] },
    { ...profile, process: { ...profile.process, names: ['*'] } },
    { ...profile, process: { ...profile.process, architectures: ['riscv'] } },
  ]) assert.throws(() => api.parseImApplicationProfile(invalid), /IM_APPLICATION_PROFILE_INVALID/)

  const policy = { schemaVersion: 1, enabled: true, failureMode: 'audit', keywords: ['secret'],
    regexPatterns: ['SECRET-[0-9]+'], dictionaries: [{ id: 'customer', terms: ['account'], minMatches: 1 }],
    labels: [{ id: 'confidential', name: 'Confidential', level: 3, patterns: ['internal'], minMatches: 1 }],
    maximumCharacters: 32768, verdictTtlMs: 3000 }
  assert.deepEqual(api.parseImTextPolicy(policy), policy)
  assert.throws(() => api.parseImTextPolicy({ ...policy, maximumCharacters: 32769 }), /IM_POLICY_INVALID/)

  const verdict = { schemaVersion: 1, platform: 'windows', processId: 100, processInstanceId: 'created:123456',
    targetId: 'target:100', surfaceId: 'surface:1', editorId: 'editor:1', contentRevision: 1,
    contentSha256: 'a'.repeat(64), policyGeneration: 7, action: 'block', ruleIds: ['regex:1'],
    classification: { label: 'Confidential', level: 3 }, createdAtMonotonicMs: 100, expiresAtMonotonicMs: 3100 }
  assert.deepEqual(api.parseImTextVerdict(verdict), verdict)
  for (const invalid of [
    { ...verdict, contentSha256: 'A'.repeat(64) }, { ...verdict, contentRevision: -1 },
    { ...verdict, policyGeneration: 0 }, { ...verdict, expiresAtMonotonicMs: 100 },
    { ...verdict, action: 'quarantine' },
  ]) assert.throws(() => api.parseImTextVerdict(invalid), /IM_VERDICT_INVALID/)

  const health = { schemaVersion: 1, adapterId: 'test-chat', platform: 'windows', state: 'active',
    architecture: 'x64', processId: 100, processInstanceId: 'created:123456', policyGeneration: 7,
    lastProbeAt: '2026-12-15T00:00:00.000Z', lastErrorCode: null }
  assert.equal(api.parseImAdapterHealth(health).state, 'active')
  assert.throws(() => api.parseImAdapterHealth({ ...health, state: 'healthy' }), /IM_HEALTH_INVALID/)
  process.stdout.write('IM text protocol tests passed.\n')
} finally { rmSync(output, { recursive: true, force: true }) }
