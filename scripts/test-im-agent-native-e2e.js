const assert = require('node:assert/strict')
const { mkdtempSync, rmSync } = require('node:fs')
const { execFileSync } = require('node:child_process')
const { resolve, join } = require('node:path')
const { tmpdir } = require('node:os')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { startImTestChat } = require('./lib/im-test-chat')
const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-real-agent-'))
const delay = ms => new Promise(resolve => setTimeout(resolve, ms))
function load(relative, name) {
  const outfile = join(output, `${name}.cjs`)
  buildSync({ entryPoints: [join(root, relative)], outfile, bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  return require(outfile)
}
async function main() {
  const native = require(join(root, 'src/native/build/Release/personal_safer.node')).im_text
  const { ImTextAgent } = load('src/electron/main/im_text/application/agent.ts', 'agent')
  const { createWindowsImTextAdapter } = load('src/electron/main/im_text/platform/windows/adapter.ts', 'adapter')
  const arch = process.env.PS_IM_TEST_ARCH === 'x86' ? 'x86' : 'x64'
  const executable = join(root, `build/im-hook/${arch}/Release/PersonalSaferImTestChat.exe`)
  const user = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true })
  const userSid = /"(S-[0-9-]+)"/u.exec(user)[1]
  let handler
  const chat = await startImTestChat({ executable })
  const other = await startImTestChat({ executable })
  const evidence = []
  const adapter = createWindowsImTextAdapter({ native,
    discovery: { subscribe: handlers => { handler = handlers; return () => {} } },
    hookDlls: { x86: join(root, 'build/im-hook/x86/Release/PersonalSaferImHook.dll'),
      x64: join(root, 'build/im-hook/x64/Release/PersonalSaferImHook.dll') } })
  const profile = { schemaVersion: 1, adapterId: 'synthetic-fixture', platforms: ['windows'],
    process: { names: ['PersonalSaferImTestChat.exe'], publishers: ['Synthetic test fixture'], architectures: [arch] },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true } }
  const policy = { schemaVersion: 1, enabled: true, failureMode: 'block', keywords: [], regexPatterns: ['SECRET-[0-9]+'],
    dictionaries: [], labels: [], maximumCharacters: 32768, verdictTtlMs: 1000 }
  const agent = new ImTextAgent({ sessionId: 1, sessionPrincipal: userSid, policyGeneration: 1,
    policy, profiles: [profile], debounceMs: 100, maxTargets: 4 }, { adapter,
    monotonicMs: () => native.monotonicMs(), nowIso: () => new Date().toISOString(),
    schedule: (callback, ms) => { const timer = setTimeout(callback, ms); return () => clearTimeout(timer) },
    logger: { info: (code, fields) => evidence.push({ code, fields }), error: (code, fields) => evidence.push({ code, fields }) } })
  try {
    await agent.start()
    // The fixture bypasses publisher discovery only for this known test executable. Native PID/window validation remains real.
    await handler.started({ adapterId: profile.adapterId, processId: chat.processId,
      processCreateTimeMs: chat.processCreateTimeMs, architecture: arch, imageName: profile.process.names[0],
      publisher: profile.process.publishers[0], uiThreadId: chat.uiThreadId, topLevelWindow: chat.topLevelWindow,
      editorWindow: chat.editorWindow, sendWindow: chat.sendWindow, sendCommandId: chat.sendCommandId })
    await chat.setText('public')
    await delay(250)
    await chat.pressEnter()
    assert.deepEqual(chat.delivered(), ['public'], 'real Agent clock did not produce a usable allow verdict')
    await chat.setText('SECRET-9271')
    await chat.pressEnter()
    assert.deepEqual(chat.delivered(), ['public'], 'strict mode leaked text before debounce completed')
    await delay(250)
    await chat.clickSend()
    assert.deepEqual(chat.delivered(), ['public'], 'native button input escaped an exact block verdict')
    await delay(1300)
    await chat.pressEnter()
    assert.deepEqual(chat.delivered(), ['public'], 'idle content lost protection after verdict TTL')
    await other.setText('SECRET-9271')
    await other.pressEnter()
    assert.deepEqual(other.delivered(), ['SECRET-9271'], 'unregistered process was affected by the Hook')
    agent.updatePolicy({ policy: { ...policy, enabled: false }, policyGeneration: 2, profiles: [] })
    await chat.pressEnter()
    assert.deepEqual(chat.delivered(), ['public', 'SECRET-9271'], 'disabling policy did not remove interception')
    assert(!JSON.stringify(evidence).includes('SECRET-9271'), 'compose text leaked into diagnostics')
  } finally { await agent.stop(); await chat.close(); await other.close() }
  console.log(`IM Agent/native integration passed (${arch}).`)
}
main().catch(error => { console.error(error); process.exitCode = 1 }).finally(() => rmSync(output, { recursive: true, force: true }))
