const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-compat-'))
function bundle(name) {
  const outfile = join(output, `${name}.cjs`)
  buildSync({ entryPoints: [join(root, `src/electron/main/modules/im_text_${name}.ts`)], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  return require(outfile)
}
try {
  const protocol = bundle('protocol')
  const policy = bundle('policy')
  const agent = bundle('agent')
  assert.equal(typeof protocol.parseImApplicationProfile, 'function')
  assert.equal(typeof policy.evaluateImText, 'function')
  assert.equal(typeof agent.ImTextAgent, 'function')
  assert.equal(typeof agent.evaluateImText, 'function')
  assert.equal(protocol.parseImTextVerdict({ schemaVersion: 1, platform: 'windows', processId: 1,
    processInstanceId: 'created:1', targetId: 'target:1', surfaceId: 'surface:1', editorId: 'editor:1',
    contentRevision: 1, contentSha256: 'a'.repeat(64), policyGeneration: 1, action: 'block',
    ruleIds: ['regex:1'], createdAtMonotonicMs: 1, expiresAtMonotonicMs: 1001 }).targetId, 'target:1')
  const result = policy.evaluateImText({ text: 'secret', policyGeneration: 1,
    policy: { schemaVersion: 1, enabled: true, failureMode: 'audit', keywords: ['secret'], regexPatterns: [],
      dictionaries: [], labels: [], maximumCharacters: 100, verdictTtlMs: 1000 },
    identity: { platform: 'windows', processId: 1, processInstanceId: 'created:1', targetId: 'target:1',
      surfaceId: 'surface:1', editorId: 'editor:1', contentRevision: 1 }, nowMonotonicMs: 1 })
  assert.equal(result.action, 'block')
  process.stdout.write('IM compatibility entrypoint tests passed.\n')
} finally { rmSync(output, { recursive: true, force: true }) }
