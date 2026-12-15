const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-policy-'))

function identity(revision = 1) {
  return {
    platform: 'windows',
    processId: 100,
    processInstanceId: 'created:123456',
    targetId: 'target:100',
    surfaceId: 'surface:1001',
    editorId: 'editor:1002',
    contentRevision: revision,
  }
}

function policy(overrides = {}) {
  return {
    schemaVersion: 1,
    enabled: true,
    failureMode: 'audit',
    keywords: ['客户密钥'],
    regexPatterns: ['SECRET-[0-9]+'],
    dictionaries: [{ id: 'customer', terms: ['account', 'client'], minMatches: 2 }],
    labels: [{ id: 'internal', name: 'Internal', level: 2, patterns: ['internal', 'private'], minMatches: 1 }],
    maximumCharacters: 32768,
    verdictTtlMs: 3000,
    ...overrides,
  }
}

try {
  const outfile = join(output, 'policy.cjs')
  buildSync({
    entryPoints: [join(root, 'src/electron/main/modules/im_text_policy.ts')],
    outfile,
    bundle: true,
    platform: 'node',
    format: 'cjs',
    logLevel: 'silent',
  })
  const api = require(outfile)

  assert.equal(api.normalizeImText('ＡＢＣ\u0000 客 户 密 钥'), 'ABC 客户密钥')
  assert.equal(api.sha256ImText('same'), api.sha256ImText('same'))
  assert.notEqual(api.sha256ImText('same'), api.sha256ImText('different'))

  const sensitive = '客户密钥： SECRET-1234 account client internal'
  const result = api.evaluateImText({
    text: sensitive,
    policyGeneration: 7,
    policy: policy(),
    identity: identity(),
    nowMonotonicMs: 100,
  })
  assert.equal(result.action, 'block')
  assert.deepEqual(result.ruleIds, [
    'keyword:客户密钥', 'regex:1', 'dictionary:customer', 'label:internal',
  ])
  assert.deepEqual(result.classification, { label: 'Internal', level: 2 })
  assert.match(result.contentSha256, /^[a-f0-9]{64}$/)
  assert.equal(result.createdAtMonotonicMs, 100)
  assert.equal(result.expiresAtMonotonicMs, 3100)
  assert.equal(JSON.stringify(result).includes('SECRET-1234'), false)
  assert.equal(JSON.stringify(result).includes('客户密钥'), true,
    'rule identifiers may contain administrator-configured keyword IDs')

  const clean = api.evaluateImText({ text: 'ordinary hello', policyGeneration: 7,
    policy: policy(), identity: identity(2), nowMonotonicMs: 200 })
  assert.equal(clean.action, 'allow')
  assert.deepEqual(clean.ruleIds, [])

  const empty = api.evaluateImText({ text: '', policyGeneration: 7,
    policy: policy(), identity: identity(3), nowMonotonicMs: 300 })
  assert.equal(empty.action, 'allow')

  const disabled = api.evaluateImText({ text: sensitive, policyGeneration: 7,
    policy: policy({ enabled: false }), identity: identity(4), nowMonotonicMs: 400 })
  assert.equal(disabled.action, 'allow')

  const truncated = api.evaluateImText({ text: 'prefix SECRET-1234 trailing', policyGeneration: 7,
    policy: policy({ maximumCharacters: 6 }), identity: identity(5), nowMonotonicMs: 500 })
  assert.equal(truncated.action, 'allow')
  assert.equal(truncated.truncated, true)

  assert.throws(() => api.compileImTextPolicy(policy({ regexPatterns: ['('] })),
    /IM_POLICY_REGEX_INVALID/)
  assert.throws(() => api.evaluateImText({ text: 'x', policyGeneration: 0,
    policy: policy(), identity: identity(), nowMonotonicMs: 1 }), /IM_EVALUATION_INPUT_INVALID/)
  assert.throws(() => api.evaluateImText({ text: 'x', policyGeneration: 7,
    policy: policy(), identity: { ...identity(), isPassword: true }, nowMonotonicMs: 1 }),
  /IM_PASSWORD_EDITOR_REJECTED/)

  process.stdout.write('IM text policy tests passed.\n')
} finally {
  rmSync(output, { recursive: true, force: true })
}
