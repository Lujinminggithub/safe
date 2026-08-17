const { strict: assert } = require('node:assert')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.policy-authority-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-policy-authority-'))
  try {
    rmSync(outputRoot, { recursive: true, force: true })
    const compile = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
      '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot,
      join(electronRoot, 'main', 'modules', 'policy_store.ts')], { cwd: electronRoot, encoding: 'utf8' })
    if (compile.status !== 0) throw new Error(`policy authority compilation failed:\n${compile.stdout}${compile.stderr}`)
    const storePath = compiledModule('main/modules/policy_store.ts')
    const probe = `const store=require(${JSON.stringify(storePath)}); store.initializePolicyStore()`
    const common = {
      ...process.env,
      PS_SYSTEM_BROKER_PACKAGED: '1',
      PS_USER_DATA_PATH: storageRoot,
      PS_POLICY_STORAGE_ROOT: '',
      PS_SYSTEM_BROKER: '',
    }
    const denied = spawnSync(process.execPath, ['-e', probe], { cwd: electronRoot, env: common, encoding: 'utf8' })
    assert.notEqual(denied.status, 0, 'packaged interactive process initialized a writable policy mirror')
    assert.match(`${denied.stdout}${denied.stderr}`, /POLICY_STORE_REQUIRES_SYSTEM_BROKER/)

    const broker = spawnSync(process.execPath, ['-e', probe], {
      cwd: electronRoot,
      env: { ...common, PS_SYSTEM_BROKER: '1' },
      encoding: 'utf8',
    })
    assert.equal(broker.status, 0, `SYSTEM broker could not initialize policy store:\n${broker.stdout}${broker.stderr}`)
    process.stdout.write('Policy store authority boundary passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
    rmSync(storageRoot, { recursive: true, force: true })
  }
}

main()
