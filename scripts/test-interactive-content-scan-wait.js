const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')

const source = readFileSync(resolve(__dirname, '..', 'src/kernel/filter/fltmgr.c'), 'utf8')

assert.match(source, /#define MAX_INTERACTIVE_VERDICT_WAIT_MS 500u/,
  'interactive file reads need a short, explicit verdict wait limit')
assert.match(source,
  /PolicyEngineWaitForFileVerdict\([\s\S]*?MAX_INTERACTIVE_VERDICT_WAIT_MS\s*\)/,
  'outbound interactive reads must use the bounded wait limit')
assert.doesNotMatch(source,
  /PolicyEngineWaitForFileVerdict\([\s\S]*?30000\s*\)/,
  'interactive reads must never wait 30 seconds for a content verdict')

console.log('interactive content-scan wait contract passed')
