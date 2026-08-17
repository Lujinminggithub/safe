const { strict: assert } = require('node:assert')
const { rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.system-info-test-build')
const source = join(electronRoot, 'main', 'modules', 'computer_information.ts')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
rmSync(outputRoot, { recursive: true, force: true })
const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
  '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--types', 'node', '--rootDir', electronRoot,
  '--outDir', outputRoot, source], { cwd: electronRoot, encoding: 'utf8' })
if (result.status !== 0) throw new Error(`${result.stdout}${result.stderr}`)
try {
  const { NetworkRateSampler, createComputerInformationView } = require(
    createCompiledModuleResolver(outputRoot, electronRoot)('main/modules/computer_information.ts'))
  const sampler = new NetworkRateSampler()
  assert.deepEqual(sampler.push([{ name: 'Ethernet', received: 1000, sent: 500 }], 1000)[0],
    { name: 'Ethernet', inBytesPerSec: 0, outBytesPerSec: 0 })
  assert.deepEqual(sampler.push([{ name: 'Ethernet', received: 3000, sent: 1500 }], 2000)[0],
    { name: 'Ethernet', inBytesPerSec: 2000, outBytesPerSec: 1000 })
  assert.deepEqual(sampler.push([{ name: 'Ethernet', received: 100, sent: 100 }], 3000)[0],
    { name: 'Ethernet', inBytesPerSec: 0, outBytesPerSec: 0 }, 'counter reset produced a negative rate')
  const view = createComputerInformationView({
    deviceName: 'PC-01', windowsVersion: 'Windows 11', agentVersion: '1.0.0.1', cpuPercent: 42,
    memory: { usedBytes: 8, totalBytes: 16 }, disks: [], network: [], uptimeSeconds: 10,
  })
  assert.equal(view.cpuPercent, 42)
  assert.throws(() => createComputerInformationView({ ...view, cpuPercent: Number.NaN }), /COMPUTER_INFO_INVALID/)
  process.stdout.write('Client system information contract passed.\n')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
}
