const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const addon = require(join(root, 'src/native/build/Release/personal_safer.node'))
const whoami = execFileSync(`${process.env.SystemRoot}\\System32\\whoami.exe`,
  ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true })
const currentUserSid = /"(S-[0-9-]+)"/i.exec(whoami)?.[1]
assert(currentUserSid, 'current user SID is unavailable')

assert(addon.im_text?.cache, 'addon.im_text.cache is unavailable')
const cache = addon.im_text.cache
assert.equal(typeof addon.im_text.monotonicMs, 'function', 'production monotonic clock is missing')
const monotonic = addon.im_text.monotonicMs()
assert(Number.isSafeInteger(monotonic) && monotonic >= 0)
assert(Math.abs(monotonic - require('node:os').uptime() * 1000) < 5000,
  'production clock does not share the Hook system-uptime epoch')
assert.throws(() => cache.create({ sessionId: 1, userSid: currentUserSid, capacity: 0 }),
  /IM_CACHE_CREATE_INVALID/)
const created = cache.create({ sessionId: 1, userSid: currentUserSid, capacity: 2 })
assert.match(created.mappingName, /^Local\\PersonalSafer-ImVerdict-/)
assert.match(created.nonce, /^[a-f0-9]{32}$/)

const verdict = {
  schemaVersion: 1,
  sessionId: 1,
  processId: 100,
  processCreateTimeMs: 123456,
  topLevelWindow: '0x1001',
  editorRuntimeId: 'uia:1.2.3',
  contentRevision: 1,
  contentSha256: 'a'.repeat(64),
  policyGeneration: 7,
  action: 'block',
  ruleIds: ['keyword:secret'],
  createdAtMonotonicMs: 100,
  expiresAtMonotonicMs: 3100,
}

assert.equal(cache.publish(verdict), true)
const query = {
  nonce: created.nonce,
  sessionId: verdict.sessionId,
  processId: verdict.processId,
  processCreateTimeMs: verdict.processCreateTimeMs,
  topLevelWindow: verdict.topLevelWindow,
  editorRuntimeId: verdict.editorRuntimeId,
  contentRevision: verdict.contentRevision,
  contentSha256: verdict.contentSha256,
  policyGeneration: verdict.policyGeneration,
  nowMonotonicMs: 200,
}
assert.deepEqual(cache.lookupForContract(query), { state: 'match', action: 'block', ruleCount: 1 })
assert.equal(cache.publish({ ...verdict, action: 'allow', ruleIds: [], createdAtMonotonicMs: 101 }), true)
assert.deepEqual(cache.lookupForContract(query), { state: 'match', action: 'allow', ruleCount: 0 })
assert.equal(cache.publish(verdict), true)
assert.equal(cache.lookupForContract({ ...query, contentRevision: 2 }).state, 'stale')
assert.equal(cache.lookupForContract({ ...query, nonce: 'b'.repeat(32) }).state, 'invalid')
assert.equal(cache.lookupForContract({ ...query, processId: 101 }).state, 'missing')
assert.equal(cache.lookupForContract({ ...query, policyGeneration: 8 }).state, 'stale')
assert.equal(cache.lookupForContract({ ...query, nowMonotonicMs: 3100 }).state, 'expired')
assert.equal(cache.remove(verdict.processId, verdict.processCreateTimeMs), true)
assert.equal(cache.lookupForContract(query).state, 'missing')

assert.throws(() => cache.publish({ ...verdict, contentSha256: 'A'.repeat(64) }), /IM_CACHE_VERDICT_INVALID/)
assert.throws(() => cache.create({ sessionId: 1, userSid: 'S-1-1-0', capacity: 2 }), /IM_CACHE_ALREADY_OPEN/)

const sddl = cache.securityForContract()
assert.match(sddl, /^D:P\(A;;[^;)]+;;;SY\)\(A;;[^;)]+;;;S-1-5-/)
assert(sddl.includes(currentUserSid), 'mapping DACL omits target user SID')
assert.doesNotMatch(sddl, /;;;WD\)|;;;AU\)|;;;BA\)/)
assert.equal((sddl.match(/\(A;;/g) || []).length, 2, 'mapping DACL contains unexpected allow ACEs')

cache.close()
assert.equal(cache.lookupForContract(query).state, 'closed')
cache.close()

process.stdout.write('IM Hook shared-cache protocol tests passed.\n')
