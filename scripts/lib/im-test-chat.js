const { spawn } = require('node:child_process')
const { readFileSync, writeFileSync, renameSync, existsSync, rmSync } = require('node:fs')
const { join } = require('node:path')
const { tmpdir } = require('node:os')

const delay = ms => new Promise(resolve => setTimeout(resolve, ms))

async function waitFor(read, predicate, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs
  let lastError
  while (Date.now() < deadline) {
    try {
      const value = read()
      if (predicate(value)) return value
    } catch (error) { lastError = error }
    await delay(25)
  }
  throw lastError || new Error('IM_TEST_CHAT_TIMEOUT')
}

async function startImTestChat({ executable, addon, visible = false }) {
  const contractFile = join(tmpdir(), `personal-safer-im-chat-${process.pid}-${Date.now()}.json`)
  const commandFile = `${contractFile}.command`
  rmSync(contractFile, { force: true })
  rmSync(commandFile, { force: true })
  const child = spawn(executable, [`--contract-file=${contractFile}`, `--command-file=${commandFile}`], { windowsHide: !visible, stdio: 'ignore' })
  const contract = await waitFor(
    () => JSON.parse(readFileSync(contractFile, 'utf8')),
    value => value.schemaVersion === 1 && value.processId === child.pid,
  )
  let revision = 0
  let commandSequence = 0
  const readContract = () => JSON.parse(readFileSync(contractFile, 'utf8'))
  const command = async (action, text = '') => {
    commandSequence += 1
    const temporary = `${commandFile}.tmp`
    writeFileSync(temporary, `${commandSequence}\n${action}\n${text}`, 'utf8')
    renameSync(temporary, commandFile)
    await waitFor(readContract, value => value.lastCommand === commandSequence)
  }
  return {
    ...contract,
    contractFile,
    child,
    revision: () => revision,
    async setText(text) {
      await command('set', text)
      revision += 1
      await delay(30)
    },
    composeText: () => readContract().composeText,
    async pressEnter() { await command('enter'); await delay(80) },
    async pressCtrlEnter() { await command('ctrl-enter'); revision += 1; await delay(80) },
    async clickSend() { await command('send'); await delay(80) },
    async deleteSelection() { await command('delete'); await delay(30) },
    async undo() { await command('undo'); await delay(30) },
    async hangTextReads() { await command('hang') },
    async unhangTextReads() { await command('unhang') },
    async destroyEditor() { await command('destroy-editor') },
    delivered: () => existsSync(contractFile) ? readContract().delivered : [],
    async waitDelivered(count) { return waitFor(readContract, value => value.delivered.length === count) },
    async close() {
      if (child.exitCode === null && !child.killed) await command('close').catch(() => {})
      if (child.exitCode === null) await Promise.race([new Promise(resolve => child.once('exit', resolve)), delay(2000)])
      if (child.exitCode === null) child.kill()
      rmSync(contractFile, { force: true }); rmSync(`${contractFile}.tmp`, { force: true })
      rmSync(commandFile, { force: true }); rmSync(`${commandFile}.tmp`, { force: true })
    },
  }
}

module.exports = { startImTestChat }
