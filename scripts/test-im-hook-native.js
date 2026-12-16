const assert = require('node:assert/strict')
const { createHash } = require('node:crypto')
const { execFileSync } = require('node:child_process')
const { existsSync, readFileSync } = require('node:fs')
const os = require('node:os')
const { join, resolve } = require('node:path')
const { startImTestChat } = require('./lib/im-test-chat')

const root = resolve(__dirname, '..')
const addonPath = join(root, 'src/native/build/Release/personal_safer.node')
const hookX64 = join(root, 'build/im-hook/x64/Release/PersonalSaferImHook.dll')
const hookX86 = join(root, 'build/im-hook/x86/Release/PersonalSaferImHook.dll')
const targetArch = process.env.PS_IM_TEST_ARCH === 'x86' ? 'x86' : 'x64'
const chatExe = join(root, `build/im-hook/${targetArch}/Release/PersonalSaferImTestChat.exe`)

assert(existsSync(hookX64), `missing x64 Hook DLL: ${hookX64}`)
assert(existsSync(hookX86), `missing x86 Hook DLL: ${hookX86}`)
assert(existsSync(chatExe), `missing synthetic chat: ${chatExe}`)
const peMachine = file => {
  const bytes = readFileSync(file)
  const peOffset = bytes.readUInt32LE(0x3c)
  assert.equal(bytes.toString('ascii', peOffset, peOffset + 4), 'PE\u0000\u0000')
  return { bytes, machine: bytes.readUInt16LE(peOffset + 4) }
}
const x86Pe = peMachine(hookX86)
const x64Pe = peMachine(hookX64)
assert.equal(x86Pe.machine, 0x14c, 'x86 Hook DLL has the wrong PE architecture')
assert.equal(x64Pe.machine, 0x8664, 'x64 Hook DLL has the wrong PE architecture')
assert(x86Pe.bytes.includes(Buffer.from('GetMsgProc\0')), 'x86 Hook DLL omits GetMsgProc export')
assert(x64Pe.bytes.includes(Buffer.from('GetMsgProc\0')), 'x64 Hook DLL omits GetMsgProc export')

const addon = require(addonPath)
assert(addon.im_text?.hook, 'addon.im_text.hook is unavailable')
assert.equal(typeof addon.im_text.hook.install, 'function')
assert.equal(typeof addon.im_text.hook.setContext, 'function')
assert.equal(typeof addon.im_text.hook.remove, 'function')
assert.equal(typeof addon.im_text.hook.status, 'function')

const whoami = execFileSync(`${process.env.SystemRoot}\\System32\\whoami.exe`,
  ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true })
const userSid = /"(S-[0-9-]+)"/i.exec(whoami)?.[1]
assert(userSid)

const digest = text => createHash('sha256').update(text, 'utf8').digest('hex')
const uptimeMs = () => Math.floor(os.uptime() * 1000)

async function main() {
  const chat = await startImTestChat({ executable: chatExe, addon })
  const cache = addon.im_text.cache
  const created = cache.create({ sessionId: 1, userSid, capacity: 16 })
  const installInput = {
    hookDllPath: targetArch === 'x86' ? hookX86 : hookX64,
    mappingName: created.mappingName,
    nonce: created.nonce,
    sessionId: 1,
    processId: chat.processId,
    processCreateTimeMs: chat.processCreateTimeMs,
    uiThreadId: chat.uiThreadId,
    topLevelWindow: chat.topLevelWindow,
    editorWindow: chat.editorWindow,
    sendWindow: chat.sendWindow,
    editorRuntimeId: `win32-edit:${chat.editorWindow}`,
    policyGeneration: 10,
    sendCommandId: chat.sendCommandId,
    sendGesture: 'enter',
    failureMode: 'audit',
  }
  let hookId
  try {
    const invalidNonce = addon.im_text.hook.install({ ...installInput, nonce: 'b'.repeat(32) })
    assert.equal(invalidNonce.success, false)
    const wrongPid = addon.im_text.hook.install({ ...installInput, processId: chat.processId + 1 })
    assert.equal(wrongPid.success, false)

    const installed = addon.im_text.hook.install(installInput)
    assert.deepEqual({ success: installed.success, win32Error: installed.win32Error }, { success: true, win32Error: 0 })
    hookId = installed.hookId
    assert.equal(addon.im_text.hook.status().length, 1)

    const publish = async (action, ttlMs = 3000) => {
      const text = chat.composeText()
      const now = uptimeMs()
      const contentSha256 = digest(text)
      assert.equal(cache.publish({
        schemaVersion: 1, sessionId: 1, processId: chat.processId,
        processCreateTimeMs: chat.processCreateTimeMs, topLevelWindow: chat.topLevelWindow,
        editorRuntimeId: installInput.editorRuntimeId, contentRevision: chat.revision(), contentSha256,
        policyGeneration: 10, action, ruleIds: action === 'block' ? ['keyword:secret'] : [],
        createdAtMonotonicMs: now, expiresAtMonotonicMs: now + ttlMs,
      }), true)
      assert.equal(addon.im_text.hook.setContext(hookId, {
        contentRevision: chat.revision(), contentSha256, policyGeneration: 10, failureMode: 'audit',
      }), true)
    }

    await chat.setText('public')
    await publish('allow')
    await chat.pressEnter()
    await chat.waitDelivered(1)
    assert.deepEqual(chat.delivered(), ['public'])

    const cleanEpoch = addon.im_text.hook.contentEpoch(hookId)

    await chat.setText('secret')
    assert.equal(addon.im_text.hook.setContext(hookId, { contentRevision: 1, contentSha256: digest('public'),
      policyGeneration: 10, expectedEpoch: cleanEpoch }), false, 'old snapshot restored an allow after text mutation')
    await publish('block')
    await chat.pressEnter()
    assert.deepEqual(chat.delivered(), ['public'])
    assert.equal(chat.composeText(), 'secret')

    await chat.pressCtrlEnter()
    assert.equal(chat.composeText(), 'secret\r\n')
    assert.deepEqual(chat.delivered(), ['public'])

    await chat.setText('button secret')
    await publish('block')
    await chat.clickSend()
    assert.deepEqual(chat.delivered(), ['public'])

    await chat.setText('stale revision is fail-open')
    await chat.pressEnter()
    await chat.waitDelivered(2)
    assert.deepEqual(chat.delivered(), ['public', 'stale revision is fail-open'])

    await chat.setText('strict missing verdict')
    assert.equal(addon.im_text.hook.setContext(hookId, {
      contentRevision: chat.revision(), contentSha256: digest(chat.composeText()), policyGeneration: 10,
      failureMode: 'block',
    }), true)
    await chat.pressEnter()
    assert.deepEqual(chat.delivered(), ['public', 'stale revision is fail-open'])

    await chat.setText('button blocked')
    await publish('block')
    await chat.clickSend()
    assert.deepEqual(chat.delivered(), ['public', 'stale revision is fail-open'])

    await chat.setText('expired verdict is fail-open')
    await publish('block', 1)
    await new Promise(resolve => setTimeout(resolve, 30))
    await chat.clickSend()
    await chat.waitDelivered(3)
    assert.equal(chat.delivered()[2], 'expired verdict is fail-open')

    await chat.setText('uninstall while typing')
    await publish('block')
    assert.deepEqual(addon.im_text.hook.remove(hookId), { success: true, win32Error: 0 })
    hookId = undefined
    await chat.pressEnter()
    await chat.waitDelivered(4)
    assert.equal(chat.delivered()[3], 'uninstall while typing')

    const reinstalled = addon.im_text.hook.install(installInput)
    assert.equal(reinstalled.success, true)
    hookId = reinstalled.hookId
    await chat.setText('nested editor')
    const beforeDelete = addon.im_text.hook.contentEpoch(hookId)
    await chat.deleteSelection()
    assert(addon.im_text.hook.contentEpoch(hookId) > beforeDelete, 'Delete did not invalidate nested editor content')
    const beforeUndo = addon.im_text.hook.contentEpoch(hookId)
    await chat.undo()
    assert(addon.im_text.hook.contentEpoch(hookId) > beforeUndo, 'Undo did not invalidate nested editor content')
    await chat.close()
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.deepEqual(addon.im_text.hook.status(), [])
    hookId = undefined
  } finally {
    if (hookId) addon.im_text.hook.remove(hookId)
    cache.close()
    await chat.close()
  }
  process.stdout.write('IM native Hook contract tests passed.\n')
}

main().catch(error => { console.error(error); process.exitCode = 1 })
