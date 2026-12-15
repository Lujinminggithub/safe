const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-agent-entry-'))
try {
  const agentOut = join(output, 'agent.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/im_text_agent.ts')], outfile: agentOut,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const agent = require(agentOut)
  assert.equal(typeof agent.ImTextAgent, 'function')
  assert.equal(typeof agent.evaluateImText, 'function')

  const entryOut = join(output, 'entry.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/im_agent_entry.ts')], outfile: entryOut,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const entry = require(entryOut)
  assert.equal(typeof entry.createImTextAgentRuntime, 'function')
  const bootstrap = { schemaVersion: 1, sessionId: 1, userSid: 'S-1-5-21-1000',
    brokerPipe: '\\\\.\\pipe\\PersonalSaferImAgent', cacheMappingName: 'Local\\PersonalSafer-ImVerdict-test',
    cacheNonce: 'a'.repeat(32), policyGeneration: 7 }
  const argument = `--im-session-agent=${Buffer.from(JSON.stringify(bootstrap)).toString('base64url')}`
  assert.deepEqual(entry.parseImAgentBootstrap(argument), bootstrap)
  assert.throws(() => entry.parseImAgentBootstrap(`--im-session-agent=${Buffer.from(JSON.stringify({
    ...bootstrap, message: 'SECRET-7',
  })).toString('base64url')}`), /IM_AGENT_BOOTSTRAP_INVALID/)
  process.stdout.write('IM session agent runtime tests passed.\n')
} finally { rmSync(output, { recursive: true, force: true }) }
