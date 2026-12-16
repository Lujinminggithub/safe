const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')
const { randomBytes } = require('node:crypto')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-broker-'))
try {
  const outfile = join(output, 'auth.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/broker_authorization.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  for (const method of ['im.text.bootstrap', 'im.text.policy', 'im.text.audit', 'im.text.health', 'im.text.shutdown']) {
    assert.equal(api.isBrokerMethodAllowed('im_session_agent', method), true, method)
  }
  assert.equal(api.isBrokerMethodAllowed('im_session_agent', 'policy.set'), false)
  assert.equal(api.isBrokerMethodAllowed('ui_readonly', 'im.text.audit'), false)

  const token = randomBytes(32)
  const request = { version: 1, id: 'im-1', method: 'im.text.policy', params: { generation: 7 } }
  request.auth = api.createImSessionAgentRequestAuth(request, token, {
    nowMs: 1000, nonce: '1'.repeat(32), sessionId: 3, userSid: 'S-1-5-21-1000',
  })
  const authorizer = new api.BrokerAuthorizer(null, { now: () => 1000,
    imSessions: [{ sessionId: 3, userSid: 'S-1-5-21-1000', token }] })
  assert.equal(authorizer.authorizeWithReason(request).role, 'im_session_agent')
  assert.equal(authorizer.authorizeWithReason(request).failure, 'BROKER_AUTH_REPLAY')

  const wrong = { ...request, id: 'im-2', auth: api.createImSessionAgentRequestAuth(
    { ...request, id: 'im-2' }, token, { nowMs: 1000, nonce: '2'.repeat(32), sessionId: 4, userSid: 'S-1-5-21-1000' }) }
  assert.equal(authorizer.authorizeWithReason(wrong).failure, 'BROKER_AUTH_INVALID')

  assert.deepEqual(api.parseImTextAuditParams({ schemaVersion: 1, adapterId: 'wechat', processId: 10,
    processInstanceId: 'created:1', action: 'block', contentSha256: 'a'.repeat(64), ruleIds: ['regex:1'],
    policyGeneration: 7, occurredAt: '2026-12-15T00:00:00.000Z' }).action, 'block')
  for (const invalid of [
    { schemaVersion: 1, text: 'SECRET' },
    { schemaVersion: 1, content: 'SECRET' },
    { schemaVersion: 1, message: 'SECRET' },
    { schemaVersion: 1, clipboard: 'SECRET' },
  ]) assert.throws(() => api.parseImTextAuditParams(invalid), /IM_AUDIT_INVALID/)

  const brokerOut = join(output, 'broker.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/im_text_broker.ts')], outfile: brokerOut,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const broker = require(brokerOut)
  const auth = { role: 'im_session_agent', sessionId: 3, userSid: 'S-1-5-21-1000',
    timestampMs: 1000, nonce: '3'.repeat(32), signature: '4'.repeat(64) }
  const projected = broker.handleImTextBrokerRequest({ version: 1, id: 'policy', method: 'im.text.policy',
    params: { knownGeneration: 0 }, auth }, 7)
  assert.equal(projected.policy.enabled, false)
  assert.deepEqual(projected.profiles, [])
  const enabled = broker.projectImTextConfiguration({ applicationControl: {
    imProcessNames: ['chat.exe'], imTrustedPublishers: ['Trusted Publisher'],
  }, fileContentInspection: { enabled: true, failureMode: 'closed', keywords: ['secret'],
    regexPatterns: [], dictionaries: [], labels: [], limits: { maxExtractedTextChars: 1000 } } }, 8)
  assert.equal(enabled.policy.enabled, true)
  assert.equal(enabled.policy.failureMode, 'block')
  assert.deepEqual(enabled.profiles[0].process.names, ['chat.exe'])
  assert.deepEqual(broker.handleImTextBrokerRequest({ version: 1, id: 'audit', method: 'im.text.audit', auth,
    params: { schemaVersion: 1, adapterId: 'wechat', processId: 10, processInstanceId: 'created:1',
      action: 'block', contentSha256: 'a'.repeat(64), ruleIds: ['regex:1'], policyGeneration: 7,
      occurredAt: '2026-12-15T00:00:00.000Z' } }, 7), { accepted: true })
  assert.equal(broker.getImTextBrokerStatus().auditCount, 1)
  process.stdout.write('IM Broker boundary tests passed.\n')
} finally { rmSync(output, { recursive: true, force: true }) }
