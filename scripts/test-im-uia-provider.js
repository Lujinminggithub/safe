const assert = require('node:assert/strict')
const { join, resolve } = require('node:path')
const { startImTestChat } = require('./lib/im-test-chat')

const root = resolve(__dirname, '..')
const addon = require(join(root, 'src/native/build/Release/personal_safer.node'))
const chatExe = join(root, 'build/im-hook/x64/Release/PersonalSaferImTestChat.exe')

assert(addon.im_text?.uia, 'addon.im_text.uia is unavailable')
assert.equal(typeof addon.im_text.uia.discover, 'function')
assert.equal(typeof addon.im_text.uia.snapshot, 'function')
assert.equal(typeof addon.im_text.uia.watch, 'function')
assert.equal(typeof addon.im_text.uia.unwatch, 'function')
assert.equal(typeof addon.im_text.uia.enumerateCandidates, 'function')

async function main() {
  const chat = await startImTestChat({ executable: chatExe, addon, visible: true })
  let activeWatchId
  try {
    const descriptor = {
      topLevelWindow: chat.topLevelWindow,
      editorWindow: chat.editorWindow,
      sendWindow: chat.sendWindow,
    }
    const candidate = addon.im_text.uia.enumerateCandidates().find(item => item.processId === chat.processId)
    assert(candidate, 'synthetic chat candidate was not enumerated')
    assert.equal(candidate.topLevelWindow, chat.topLevelWindow)
    assert.equal(candidate.editorWindow, chat.editorWindow)
    assert.equal(candidate.sendWindow, chat.sendWindow)
    const probeInput = {
      processId: chat.processId,
      processCreateTimeMs: chat.processCreateTimeMs,
      descriptor,
    }
    const probe = addon.im_text.uia.discover({
      ...probeInput,
    })
    assert.equal(probe.state, 'active')
    assert.equal(probe.editor.isPassword, false)
    assert.match(probe.editor.pattern, /^(ValuePattern|StandardEdit)$/)

    await chat.setText('客户机密')
    const snapshot = addon.im_text.uia.snapshot(probe.editor)
    assert.equal(snapshot.state, 'active')
    assert.equal(snapshot.text, '客户机密')
    assert.match(snapshot.runtimeId, /^[A-Za-z0-9:.-]{1,256}$/)

    assert(['PROCESS_IDENTITY_MISMATCH', 'WINDOW_OWNERSHIP_MISMATCH'].includes(
      addon.im_text.uia.discover({ ...probeInput, processId: chat.processId + 1 }).errorCode))
    assert.equal(addon.im_text.uia.discover({ ...probeInput, processCreateTimeMs: chat.processCreateTimeMs + 1 }).errorCode, 'PROCESS_IDENTITY_MISMATCH')
    assert.equal(addon.im_text.uia.discover({ ...probeInput, descriptor: { ...descriptor, sendWindow: '0x1' } }).state, 'unsupported')
    assert.equal(addon.im_text.uia.discover({ ...probeInput, descriptor: { ...descriptor, editorWindow: chat.passwordWindow } }).errorCode, 'PASSWORD_EDITOR')
    assert.equal(addon.im_text.uia.discover({ ...probeInput, descriptor: { ...descriptor, editorWindow: chat.staticWindow } }).errorCode, 'TEXT_PATTERN_UNAVAILABLE')

    let changed
    const changedPromise = new Promise(resolve => { changed = resolve })
    const watchId = addon.im_text.uia.watch(probe.editor, event => changed(event))
    activeWatchId = watchId
    assert.match(watchId, /^im-uia-watch-/)
    await chat.setText('watch change')
    const watchEvent = await Promise.race([
      changedPromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('UIA_WATCH_TIMEOUT')), 2000)),
    ])
    assert.deepEqual(watchEvent, { event: 'valueChanged' })
    assert.equal(addon.im_text.uia.unwatch(watchId), true)
    activeWatchId = undefined
    assert.equal(addon.im_text.uia.unwatch(watchId), false)

    await chat.setText('x'.repeat(32769))
    assert.equal(addon.im_text.uia.snapshot(probe.editor).errorCode, 'TEXT_TOO_LARGE')
    await chat.setText('hang')
    await chat.hangTextReads()
    const started = Date.now()
    assert.equal(addon.im_text.uia.snapshot(probe.editor).errorCode, 'TEXT_READ_TIMEOUT')
    assert(Date.now() - started < 200, 'hung text read exceeded bounded timeout')
    await chat.unhangTextReads()
    await chat.destroyEditor()
    assert.equal(addon.im_text.uia.snapshot(probe.editor).errorCode, 'EDITOR_IDENTITY_MISMATCH')
  } finally {
    if (activeWatchId) addon.im_text.uia.unwatch(activeWatchId)
    await chat.close()
  }
  process.stdout.write('IM UIA provider tests passed.\n')
}

main().catch(error => { console.error(error); process.exitCode = 1 })
