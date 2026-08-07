const { strict: assert } = require('assert')
const { readFileSync, rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-process-identity-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['runtime.ts', 'native_loader.ts', 'process_identity.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR process identity compilation failed:\n${result.stdout}${result.stderr}`)
}

function main() {
  try {
    compile()
    const nativeLoader = require(compiledModule('main/modules/native_loader.ts'))
    let actualCreateTimeMs = 2000
    let calls = 0
    nativeLoader.getAddon = () => ({
      dlp: { identity_resolver: { resolveProcess: (pid) => {
        calls++
        return { available: true, processId: pid, imagePath: 'C:\\Tools\\sample.exe', createTimeMs: actualCreateTimeMs,
          groupSids: [], signatureTrusted: true, publisher: 'Trusted Vendor', sha256: 'a'.repeat(64) }
      } } },
    })
    const identity = require(compiledModule('main/modules/process_identity.ts'))

    let resolved = identity.resolveProcessIdentityForProcessKey(42, 'sample.exe', '42:1000')
    assert.equal(resolved.available, false, 'native PID-reuse mismatch was trusted by the TypeScript boundary')
    assert.equal(resolved.stage, 'process-reused')
    assert.equal(resolved.createTimeMs, 2000)

    identity.invalidateProcessIdentity()
    resolved = identity.resolveProcessIdentityForProcessKey(42, 'sample.exe', '42:2000')
    assert.equal(resolved.available, true, 'matching process instance was rejected')
    assert.equal(resolved.createTimeMs, 2000)
    const callsAfterMatch = calls
    assert.equal(identity.resolveProcessIdentityForProcessKey(42, 'sample.exe', '42:2000').available, true)
    assert.equal(calls, callsAfterMatch, 'verified process instance was not cached')

    actualCreateTimeMs = 3000
    resolved = identity.resolveProcessIdentityForProcessKey(42, 'sample.exe', '41:3000')
    assert.equal(resolved.available, false, 'process key for another PID was accepted')
    assert.equal(calls, callsAfterMatch, 'invalid process key reached the native resolver')

    const brokerSource = readFileSync(join(electronRoot, 'main', 'modules', 'system_broker.ts'), 'utf8')
    assert(/resolveProcessIdentityForProcessKey\([\s\S]{0,240}scanProcessKey/.test(brokerSource),
      'asynchronous content scan does not carry the frozen process key into identity resolution')

    process.stdout.write('EDR process identity boundary tests passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
