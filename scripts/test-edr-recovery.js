const { strict: assert } = require('assert')
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-recovery-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_types.ts', 'edr_response_store.ts', 'edr_recovery.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`EDR recovery compilation failed:\n${result.stdout}${result.stderr}`)
}

async function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-recovery-'))
  try {
    compile()
    const { EdrResponseStore } = require(compiledModule('main/modules/edr_response_store.ts'))
    const { EdrRecoveryExecutor } = require(compiledModule('main/modules/edr_recovery.ts'))
    const store = new EdrResponseStore(join(storageRoot, 'journal'))
    const quarantineRoot = join(storageRoot, 'quarantine')
    const source = join(storageRoot, 'sample.bin')
    writeFileSync(source, 'sensitive payload', 'utf8')
    let recoveryWasDurable = false
    const executor = new EdrRecoveryExecutor({
      store, quarantineRoot,
      beforeMove: () => { recoveryWasDurable = store.listRecovery().length === 1 },
      rollbackPersistence: async () => ({ success: true, digest: 'd'.repeat(64) }),
    })
    const identity = executor.inspectFile(source)
    const result = await executor.quarantineFile({
      responseId: 'response-1', incidentId: 'incident-1', findingId: 'finding-1', sourcePath: source,
      actorProcessKey: '42:1000', policyGeneration: 7, expectedIdentity: identity,
    })
    assert.equal(result.success, true)
    assert.equal(recoveryWasDurable, true, 'file moved before recovery journal was durable')
    assert.equal(readFileSync(result.quarantinePath, 'utf8'), 'sensitive payload')
    assert.deepEqual(await executor.quarantineFile({ responseId: 'response-1', incidentId: 'incident-1', findingId: 'finding-1', sourcePath: source,
      actorProcessKey: '42:1000', policyGeneration: 7, expectedIdentity: identity }), result, 'duplicate response was not idempotent')

    const drift = join(storageRoot, 'drift.bin')
    writeFileSync(drift, 'first', 'utf8')
    const stale = executor.inspectFile(drift)
    writeFileSync(drift, 'changed', 'utf8')
    await assert.rejects(() => executor.quarantineFile({ responseId: 'detection-drift', incidentId: 'incident-1',
      findingId: 'finding-1', sourcePath: drift, actorProcessKey: '42:1000', policyGeneration: 7,
      expectedIdentity: executor.inspectFile(drift), detectedSha256: stale.sha256 }), /EDR_DETECTED_CONTENT_MISMATCH/)
    await assert.rejects(() => executor.quarantineFile({ responseId: 'response-2', incidentId: 'incident-1', findingId: 'finding-1', sourcePath: drift,
      actorProcessKey: '42:1000', policyGeneration: 7, expectedIdentity: stale }), /EDR_FILE_IDENTITY_MISMATCH/)

    await assert.rejects(() => executor.rollbackPersistence({ responseId: 'response-3', incidentId: 'incident-1', findingId: 'finding-1',
      actorProcessKey: '42:1000', policyGeneration: 7, targetKind: 'registry', normalizedTarget: 'hklm\\software\\sample',
      originalType: 'REG_SZ', originalValueDigest: 'a'.repeat(64), aclDigest: 'b'.repeat(64), trustedBlob: false, encryptedBlobRef: 'blob-1' }), /EDR_RECOVERY_BLOB_UNTRUSTED/)
    const rollback = await executor.rollbackPersistence({ responseId: 'response-4', incidentId: 'incident-1', findingId: 'finding-1',
      actorProcessKey: '42:1000', policyGeneration: 7, targetKind: 'registry', normalizedTarget: 'hklm\\software\\sample',
      originalType: 'REG_SZ', originalValueDigest: 'a'.repeat(64), aclDigest: 'b'.repeat(64), trustedBlob: true, encryptedBlobRef: 'blob-2' })
    assert.equal(rollback.success, true)
    assert.equal(store.listRecovery().length, 2)
    writeFileSync(result.quarantinePath, 'modified quarantine contents')
    await assert.rejects(() => executor.quarantineFile({ responseId: 'response-1', incidentId: 'incident-1',
      findingId: 'finding-1', sourcePath: source, actorProcessKey: '42:1000', policyGeneration: 7,
      expectedIdentity: identity }), /EDR_QUARANTINE_IDENTITY_CHANGED/)
    process.stdout.write('EDR recovery executor tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1 })
