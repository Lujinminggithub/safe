const assert = require('node:assert/strict')
const { existsSync, mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { buildSync } = require('../src/electron/node_modules/esbuild')

const root = mkdtempSync(join(tmpdir(), 'ps-classification-cache-'))
const output = join(root, 'cache.cjs')
process.env.PS_USER_DATA_PATH = root

try {
  buildSync({
    entryPoints: [resolve(__dirname, '../src/electron/main/modules/file_classification_cache.ts')],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    external: ['electron'],
    outfile: output,
    logLevel: 'silent',
  })
  const cache = require(output)
  const key = cache.classificationCacheKey('C:\\data\\secret.png', 7, 123, 456)
  const originalInstance = cache.classificationCacheKey('C:\\data\\secret.png', 7, 123, 456,
    { device: '1', fileId: '100', changedNs: '1000' })
  assert.notEqual(originalInstance, cache.classificationCacheKey('C:\\data\\secret.png', 7, 123, 456,
    { device: '1', fileId: '101', changedNs: '1000' }), 'same-path replacement reused a cached classification')
  assert.notEqual(originalInstance, cache.classificationCacheKey('C:\\data\\secret.png', 7, 123, 456,
    { device: '1', fileId: '100', changedNs: '1001' }), 'write with preserved mtime reused a cached classification')
  const evidence = {
    sha256: 'a'.repeat(64),
    detectedType: { extension: '.png', mime: 'image/png', family: 'image', confidence: 'magic' },
    matches: [{ kind: 'keyword', ruleId: 'secret', count: 1 }],
    classification: { label: 'Confidential', level: 3 },
    warnings: [],
    metrics: { sourceBytes: 123, expandedBytes: 123, extractedTextChars: 6, archiveEntries: 0, pdfPages: 0, durationMs: 1 },
    sourceIdentity: { size: '123', lastWriteFileTime: '456' },
  }
  cache.setCachedClassification(key, evidence, 60)
  assert.deepEqual(cache.getCachedClassification(key), evidence)
  assert.ok(existsSync(join(root, 'config', 'file-classification-cache.json')))
  cache.clearClassificationCache()
  assert.equal(cache.getCachedClassification(key), null)
  console.log('Persistent file-classification cache gate passed.')
} finally {
  rmSync(root, { recursive: true, force: true })
}
