const { strict: assert } = require('assert')
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('fs')
const { tmpdir } = require('os')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-signed-baseline-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const sources = ['edr_signed_baseline.ts'].map((name) => join(electronRoot, 'main', 'modules', name))
const families = ['service', 'driver', 'autorun', 'com', 'office_addin', 'browser_extension', 'firewall_rule']

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`signed baseline compilation failed:\n${result.stdout}${result.stderr}`)
}

function main() {
  const storageRoot = mkdtempSync(join(tmpdir(), 'personalsafer-edr-baseline-'))
  try {
    compile()
    const { EdrSignedBaselineStore } = require(join(outputRoot, 'edr_signed_baseline.js'))
    assert(readFileSync(sources[0], 'utf8').includes('value.items.length > 65_536'),
      'signed store capacity is lower than the bounded native inventory')
    const crypto = {
      sealKey: (value) => Buffer.from(value).toString('base64'),
      unsealKey: (value) => Buffer.from(value, 'base64'),
    }
    const recoveryPayload = Buffer.from('dpapi-protected-registry-value').toString('base64')
    const items = families.map((family, index) => ({ id: `${family}:item`, family, digest: String(index + 1).repeat(64),
      ...(family === 'service' ? { recoveryBlob: recoveryPayload } : {}) }))
    const store = new EdrSignedBaselineStore(storageRoot, crypto)
    assert.equal(store.load(), undefined)
    store.save({ generation: 1, capturedAtMs: 1_000, items })
    const loadedItems = new EdrSignedBaselineStore(storageRoot, crypto).load().items
    assert.equal(loadedItems[0].encryptedBlobRef.startsWith('blob-'), true)
    assert.equal(loadedItems[0].recoveryBlob, undefined, 'inline recovery material leaked into the signed baseline')
    assert.deepEqual(new EdrSignedBaselineStore(storageRoot, crypto).readRecoveryBlob(loadedItems[0].encryptedBlobRef),
      Buffer.from(recoveryPayload, 'base64'))
    const recoveryPath = join(storageRoot, 'recovery-blobs', loadedItems[0].encryptedBlobRef)
    writeFileSync(recoveryPath, 'broken', 'utf8')
    const missingRecovery = new EdrSignedBaselineStore(storageRoot, crypto)
    missingRecovery.load()
    assert.equal(missingRecovery.health().state, 'degraded', 'corrupt recovery material did not degrade baseline health')
    assert.throws(() => missingRecovery.readRecoveryBlob(loadedItems[0].encryptedBlobRef), /CORRUPT/)
    writeFileSync(recoveryPath, Buffer.from(recoveryPayload, 'base64'))
    writeFileSync(join(storageRoot, 'persistence-baseline.json'), '{broken', 'utf8')
    const recovered = new EdrSignedBaselineStore(storageRoot, crypto)
    assert.equal(recovered.load().generation, 1, 'valid signed backup was not selected')
    assert.equal(recovered.health().state, 'degraded')
    writeFileSync(join(storageRoot, 'persistence-baseline.json'), readFileSync(join(storageRoot, 'persistence-baseline.backup.json'), 'utf8').replace(items[0].digest, 'f'.repeat(64)), 'utf8')
    assert.equal(new EdrSignedBaselineStore(storageRoot, crypto).load().generation, 1, 'tampered primary displaced valid backup')
    writeFileSync(join(storageRoot, 'persistence-baseline.backup.json'), '{broken', 'utf8')
    assert.throws(() => new EdrSignedBaselineStore(storageRoot, crypto).load(), /EDR_SIGNED_BASELINE_CORRUPT/)
    assert.throws(() => store.save({ generation: 2, capturedAtMs: 2_000, items: items.slice(0, 6) }), /FAMILIES_INCOMPLETE/)
    process.stdout.write('EDR signed persistence baseline tests passed.\n')
  } finally {
    rmSync(storageRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
