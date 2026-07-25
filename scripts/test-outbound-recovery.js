const { copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { build } = require('../src/electron/node_modules/esbuild')

function metadata(target, channel, processName = 'vmtoolsd.exe') {
  const value = Buffer.alloc(1572)
  value.writeUInt32LE(0x4d535350, 0)
  value.writeUInt16LE(1, 4)
  value.writeUInt16LE(value.length, 6)
  value.writeUInt32LE(4242, 8)
  value.writeUInt32LE(channel, 12)
  value.writeUInt16LE(Math.min(processName.length, 259), 24)
  value.writeUInt16LE(Math.min(target.length, 511), 26)
  value.write(processName.slice(0, 259), 28, 'utf16le')
  value.write(target.slice(0, 511), 548, 'utf16le')
  return value
}

function journalRecords(root) {
  const directory = join(root, 'PersonalSafer', 'OutboundTransactions')
  return existsSync(directory)
    ? readdirSync(directory).filter((name) => name.endsWith('.json'))
      .map((name) => JSON.parse(readFileSync(join(directory, name), 'utf8')))
    : []
}

async function main() {
  if (process.platform !== 'win32') {
    process.stdout.write('Outbound recovery tests skipped: NTFS ADS requires Windows.\n')
    return
  }
  const directory = mkdtempSync(join(tmpdir(), 'personalsafer-outbound-'))
  const bundle = join(directory, 'outbound_delivery.cjs')
  const mockAdjudicator = join(directory, 'file_content_adjudicator.js')
  writeFileSync(mockAdjudicator, `
exports.adjudicateFile = async (fileName) => ({
  fileName,
  policyGeneration: 7,
  action: fileName.includes('blocked') ? 'block' : 'allow',
  ttlSeconds: 60,
  reason: 'test-verdict'
})
`)
  await build({
    entryPoints: [resolve(__dirname, '..', 'src', 'electron', 'main', 'modules', 'outbound_delivery.ts')],
    outfile: bundle,
    bundle: true,
    platform: 'node',
    format: 'cjs',
    plugins: [{
      name: 'mock-adjudicator',
      setup(build) {
        build.onResolve({ filter: /^\.\/file_content_adjudicator$/ }, () => ({ path: mockAdjudicator }))
      },
    }],
  })

  const previousProgramData = process.env.ProgramData
  process.env.ProgramData = directory
  try {
    const staging = join(directory, 'PersonalSafer', 'Quarantine', 'OutboundStaging')
    require('node:fs').mkdirSync(staging, { recursive: true })
    const deliveredTarget = join(directory, 'delivered.txt')
    const deliveredSource = join(staging, 'outbound_allow.tmp')
    writeFileSync(deliveredSource, 'allow-content')
    writeFileSync(`${deliveredSource}:PersonalSafer.Outbound`, metadata(deliveredTarget, 3))

    let deliveryAttempts = 0
    const addon = { dlp: { kernel_comm: {
      normalizeFilePath: (value) => value,
      deliverOutboundFile: ({ source, target }) => {
        deliveryAttempts++
        copyFileSync(source, target)
        return { success: true }
      },
    } } }
    const delivery = require(bundle)
    const first = await delivery.recoverOutboundTransactions(addon)
    if (first.length !== 1 || first[0].transaction.state !== 'delivered') throw new Error('orphan allow recovery failed')
    if (readFileSync(deliveredTarget, 'utf8') !== 'allow-content' || existsSync(deliveredSource)) {
      throw new Error('delivered source commit/cleanup failed')
    }

    const blockedTarget = join(directory, 'blocked-target.txt')
    const blockedSource = join(staging, 'outbound_blocked.tmp')
    writeFileSync(blockedSource, 'blocked-content')
    writeFileSync(`${blockedSource}:PersonalSafer.Outbound`, metadata(blockedTarget, 4))
    const blocked = await delivery.recoverOutboundTransactions(addon)
    if (!blocked.some((item) => item.transaction.state === 'blocked')) throw new Error('blocked evidence recovery failed')
    const blockedRecord = journalRecords(directory).find((item) => item.target === blockedTarget)
    if (!blockedRecord?.evidencePath || !existsSync(blockedRecord.evidencePath) || existsSync(blockedTarget)) {
      throw new Error('blocked evidence was not retained')
    }

    const retryTarget = join(directory, 'retry-target.txt')
    const retrySource = join(staging, 'outbound_retry.tmp')
    writeFileSync(retrySource, 'retry-content')
    writeFileSync(`${retrySource}:PersonalSafer.Outbound`, metadata(retryTarget, 3))
    let failOnce = true
    addon.dlp.kernel_comm.deliverOutboundFile = ({ source, target }) => {
      if (failOnce) {
        failOnce = false
        return { success: false, error: 'SIMULATED_DELIVERY_FAILURE', errorCode: 5 }
      }
      copyFileSync(source, target)
      return { success: true }
    }
    const failed = await delivery.recoverOutboundTransactions(addon)
    if (!failed.some((item) => item.transaction.state === 'failed') || !existsSync(retrySource)) {
      throw new Error('failed delivery did not retain staging source')
    }
    const retried = await delivery.recoverOutboundTransactions(addon)
    if (!retried.some((item) => item.transaction.state === 'delivered') || existsSync(retrySource)) {
      throw new Error('failed delivery was not recovered idempotently')
    }
    if (readFileSync(retryTarget, 'utf8') !== 'retry-content' || deliveryAttempts !== 1) {
      throw new Error('recovered delivery content mismatch')
    }
    process.stdout.write('Outbound recovery tests passed.\n')
  } finally {
    if (previousProgramData === undefined) delete process.env.ProgramData
    else process.env.ProgramData = previousProgramData
    rmSync(directory, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exitCode = 1
})
